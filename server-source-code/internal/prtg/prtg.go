// Package prtg pauses and resumes devices in PRTG Network Monitor through its HTTP API.
package prtg

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
)

const (
	requestTimeout = 20 * time.Second
	// A large PRTG needs a while to put the list of all devices together.
	listTimeout = 2 * time.Minute
	maxResponse = 32 << 20
	maxDevices  = 50000 // the most PRTG returns at once
)

// Object states in which a device is paused by hand, for good or for a while.
const (
	statusPausedByUser = 7
	statusPausedUntil  = 12
)

// ErrTimeout means that PRTG did not answer in time.
var ErrTimeout = errors.New("PRTG took too long to answer")

// RefusedError means that PRTG answered and did not do what it was asked.
type RefusedError struct{ message string }

func (e *RefusedError) Error() string { return e.message }

// Device is a device in PRTG, which holds the sensors of a machine.
type Device struct {
	ID      int64
	Name    string
	Address string // host name or IP address
	Group   string
	// Paused is set when a user has paused the device or something above it.
	Paused bool
}

// Client talks to one PRTG core server.
type Client struct {
	base string
	key  string
	http *http.Client
}

// Config is what a connection needs.
type Config struct {
	URL    string // such as https://prtg.lan
	APIKey string
	// Fingerprint pins the certificate by its SHA-256 hash. Without one it must be valid.
	Fingerprint string
}

// New creates a client. It connects with the first request, which fails with a
// hypervisor.CertificateError when the certificate is not trusted.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	return &Client{
		base: strings.TrimSuffix(cfg.URL, "/"),
		key:  cfg.APIKey,
		http: hypervisor.NewHTTPClient(listTimeout, cfg.Fingerprint, u.Hostname()),
	}, nil
}

// Close closes idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) get(ctx context.Context, timeout time.Duration, path string, query url.Values) ([]byte, error) {
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, err := c.do(limited, path, query)
	var late net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &late) && late.Timeout() {
		return nil, ErrTimeout
	}
	return body, err
}

func (c *Client) do(ctx context.Context, path string, query url.Values) ([]byte, error) {
	query.Set("apitoken", c.key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+query.Encode(), nil)
	if err != nil {
		return nil, errors.New("invalid address")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The error would show the address with the API key in it.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return body, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, &RefusedError{"PRTG refused the API key. Check the key and its access rights"}
	case http.StatusFound:
		return body, redirectError(resp.Header.Get("Location"))
	}
	var answer struct {
		Error string `xml:"error"`
	}
	if xml.Unmarshal(body, &answer) == nil && strings.TrimSpace(answer.Error) != "" {
		return nil, &RefusedError{"PRTG: " + strings.TrimSpace(answer.Error)}
	}
	return nil, &RefusedError{fmt.Sprintf("PRTG answered with status %d", resp.StatusCode)}
}

// redirectError tells the pages PRTG sends browsers to after an error from those after success.
func redirectError(location string) error {
	u, err := url.Parse(location)
	if err != nil {
		return &RefusedError{"PRTG sent an unexpected answer"}
	}
	if message := u.Query().Get("errormsg"); message != "" {
		return &RefusedError{"PRTG: " + message}
	}
	path := strings.ToLower(u.Path)
	switch {
	case strings.Contains(path, "login"):
		return &RefusedError{"PRTG refused the API key. Check the key and its access rights"}
	case strings.Contains(path, "error"), u.Host != "" && path == "":
		return &RefusedError{"PRTG sent an unexpected answer"}
	}
	return nil
}

// Devices lists all devices the API key may see. That can take minutes.
func (c *Client) Devices(ctx context.Context) ([]Device, error) {
	return c.table(ctx, listTimeout, url.Values{"count": {strconv.Itoa(maxDevices)}})
}

// HasDevices reports whether the API key may see any device.
func (c *Client) HasDevices(ctx context.Context) (bool, error) {
	devices, err := c.table(ctx, requestTimeout, url.Values{"count": {"1"}})
	return len(devices) > 0, err
}

// Device looks at one device. It returns nil when PRTG does not have it.
func (c *Client) Device(ctx context.Context, id int64) (*Device, error) {
	devices, err := c.table(ctx, requestTimeout, url.Values{"count": {"1"}, "filter_objid": {strconv.FormatInt(id, 10)}})
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.ID == id {
			return &d, nil
		}
	}
	return nil, nil
}

func (c *Client) table(ctx context.Context, timeout time.Duration, query url.Values) ([]Device, error) {
	query.Set("content", "devices")
	query.Set("columns", "objid,device,host,group,status")
	body, err := c.get(ctx, timeout, "/api/table.json", query)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Devices *[]struct {
			ID     json.Number `json:"objid"`
			Name   string      `json:"device"`
			Host   string      `json:"host"`
			Group  string      `json:"group"`
			Status json.Number `json:"status_raw"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || answer.Devices == nil {
		return nil, &RefusedError{"the server does not answer like PRTG"}
	}
	devices := make([]Device, 0, len(*answer.Devices))
	for _, d := range *answer.Devices {
		id, err := d.ID.Int64()
		if err != nil {
			continue
		}
		status, _ := d.Status.Int64()
		devices = append(devices, Device{
			ID: id, Name: d.Name, Address: strings.TrimSpace(d.Host), Group: d.Group,
			Paused: status == statusPausedByUser || status == statusPausedUntil,
		})
	}
	return devices, nil
}

// Pause pauses a device with all its sensors. PRTG resumes it by itself after the duration.
func (c *Client) Pause(ctx context.Context, device int64, duration time.Duration, message string) error {
	_, err := c.get(ctx, requestTimeout, "/api/pauseobjectfor.htm", url.Values{
		"id": {strconv.FormatInt(device, 10)}, "duration": {strconv.Itoa(int(duration.Minutes()))}, "pausemsg": {message},
	})
	return err
}

// Resume ends the pause of a device. Sensors that were paused one by one stay paused.
func (c *Client) Resume(ctx context.Context, device int64) error {
	_, err := c.get(ctx, requestTimeout, "/api/pause.htm", url.Values{"id": {strconv.FormatInt(device, 10)}, "action": {"1"}})
	return err
}
