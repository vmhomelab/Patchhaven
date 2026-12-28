package hypervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ContaboURL is the address of the Contabo API. It is the same for every customer.
const ContaboURL = "https://api.contabo.com"

const (
	contaboTokenPath   = "/auth/realms/contabo/protocol/openid-connect/token" // #nosec G101 -- a path
	contaboPageSize    = 100
	contaboMaxPages    = 1000
	contaboMaxResponse = 32 << 20
	contaboTries       = 3
)

var (
	contaboRetryWait = 2 * time.Second
	// contaboRollbackTime is how long a rollback is given, because nothing shows when it is over.
	contaboRollbackTime = time.Minute
)

var errContaboNotFound = errors.New("Contabo: not found") //nolint:staticcheck // a name

// contabo manages the snapshots of VPS at Contabo. The API has no tasks: it answers once it has
// accepted a request, so a task here is "<create|delete> <instance> <snapshot name>", and it
// has ended when the snapshot turns up in the list or disappears from it. A rollback is
// "rollback <instance> <Unix time>" and counts as ended after a while.
type contabo struct {
	base, tokenURL string
	form           url.Values
	http, auth     *http.Client
	token          string
	tokenExpires   time.Time
}

type contaboInstance struct {
	InstanceID  int64  `json:"instanceId"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	MACAddress  string `json:"macAddress"`
	Status      string `json:"status"` // such as running or stopped
}

func (i contaboInstance) vm() VM {
	vm := VM{Ref: strconv.FormatInt(i.InstanceID, 10), Name: i.Name}
	if i.DisplayName != "" {
		vm.Name = i.DisplayName
	}
	if i.MACAddress != "" {
		vm.MACs = []string{i.MACAddress}
	}
	return vm
}

type contaboSnapshot struct {
	SnapshotID     string `json:"snapshotId"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	CreatedDate    string `json:"createdDate"`
	AutoDeleteDate string `json:"autoDeleteDate"`
}

func newContabo(cfg Config, u *url.URL) *contabo {
	// Contabo signs in on auth.contabo.com.
	authHost := strings.Replace(u.Host, "api.", "auth.", 1)
	authURL := url.URL{Scheme: u.Scheme, Host: authHost, Path: contaboTokenPath}
	return &contabo{
		base:     strings.TrimSuffix(cfg.URL, "/") + "/v1/compute/instances",
		tokenURL: authURL.String(),
		form: url.Values{
			"grant_type": {"password"}, "client_id": {cfg.ClientID}, "client_secret": {cfg.ClientSecret},
			"username": {cfg.Username}, "password": {cfg.Secret},
		},
		http: newHTTPClient(cfg, u.Hostname()),
		auth: newHTTPClient(cfg, authURL.Hostname()),
	}
}

func (c *contabo) Close() {
	c.http.CloseIdleConnections()
	c.auth.CloseIdleConnections()
}

// send repeats a request that Contabo refuses because there were too many.
func (c *contabo) send(ctx context.Context, client *http.Client, build func() (*http.Request, error)) (int, []byte, error) {
	for try := 1; ; try++ {
		req, err := build()
		if err != nil {
			return 0, nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, contaboMaxResponse))
		_ = resp.Body.Close()
		if err != nil {
			return 0, nil, err
		}
		if resp.StatusCode != http.StatusTooManyRequests || try == contaboTries {
			return resp.StatusCode, b, nil
		}
		select {
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		case <-time.After(time.Duration(try) * contaboRetryWait):
		}
	}
}

func (c *contabo) signIn(ctx context.Context) error {
	if c.token != "" && time.Now().Before(c.tokenExpires) {
		return nil
	}
	status, b, err := c.send(ctx, c.auth, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(c.form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		return req, err
	})
	if err != nil {
		return err
	}
	if status == http.StatusBadRequest || status == http.StatusUnauthorized {
		return errors.New("Contabo refused to sign in. Check the client ID, the client secret, the API user and the API password") //nolint:staticcheck // shown to users
	}
	var token struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &token) != nil || token.AccessToken == "" {
		return fmt.Errorf("signing in at Contabo failed with status %d", status)
	}
	c.token = token.AccessToken
	// Renewed early, so that it does not expire on the way.
	c.tokenExpires = time.Now().Add(time.Duration(token.ExpiresIn)*time.Second - requestTimeout)
	return nil
}

type contaboPage struct {
	Pagination struct {
		TotalPages int `json:"totalPages"`
	} `json:"_pagination"`
	Data json.RawMessage `json:"data"`
}

func (c *contabo) do(ctx context.Context, method, path string, body, out any) (pages int, err error) {
	if err := c.signIn(ctx); err != nil {
		return 0, err
	}
	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return 0, err
		}
	}
	status, b, err := c.send(ctx, c.http, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("x-request-id", uuid.New().String())
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return 0, err
	}
	if status < 200 || status > 299 {
		return 0, contaboError(status, b)
	}
	if out == nil {
		return 0, nil
	}
	var page contaboPage
	if err := json.Unmarshal(b, &page); err != nil {
		return 0, errors.New("unexpected answer from Contabo")
	}
	return page.Pagination.TotalPages, json.Unmarshal(page.Data, out)
}

func contaboError(status int, body []byte) error {
	var answer struct {
		Message any `json:"message"`
	}
	_ = json.Unmarshal(body, &answer)
	message := fmt.Sprintf("status %d", status)
	if answer.Message != nil && answer.Message != "" {
		message = fmt.Sprintf("%v (%s)", answer.Message, message)
	}
	if status == http.StatusNotFound {
		return fmt.Errorf("%w: %s", errContaboNotFound, message)
	}
	return errors.New("Contabo: " + message) //nolint:staticcheck // a name
}

// instancePath also makes sure that the reference cannot lead to another part of the API.
func instancePath(ref string) (string, error) {
	id, err := strconv.ParseInt(ref, 10, 64)
	if err != nil || id <= 0 {
		return "", ErrVMNotFound
	}
	return "/" + strconv.FormatInt(id, 10), nil
}

func instanceError(err error) error {
	if errors.Is(err, errContaboNotFound) {
		return ErrVMNotFound
	}
	return err
}

func (c *contabo) ListVMs(ctx context.Context) ([]VM, error) {
	instances, err := contaboList[contaboInstance](ctx, c, "")
	if err != nil {
		return nil, err
	}
	vms := make([]VM, len(instances))
	for i, instance := range instances {
		vms[i] = instance.vm()
	}
	return vms, nil
}

// contaboList fetches all pages of a list.
func contaboList[T any](ctx context.Context, c *contabo, path string) ([]T, error) {
	var all []T
	for page := 1; page <= contaboMaxPages; page++ {
		var items []T
		pages, err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s?page=%d&size=%d", path, page, contaboPageSize), nil, &items)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if page >= pages || len(items) == 0 {
			break
		}
	}
	return all, nil
}

func (c *contabo) VM(ctx context.Context, ref string) (VM, error) {
	path, err := instancePath(ref)
	if err != nil {
		return VM{}, err
	}
	instance, err := c.instance(ctx, path)
	return instance.vm(), err
}

func (c *contabo) instance(ctx context.Context, path string) (contaboInstance, error) {
	var instances []contaboInstance
	if _, err := c.do(ctx, http.MethodGet, path, nil, &instances); err != nil {
		return contaboInstance{}, instanceError(err)
	}
	if len(instances) == 0 {
		return contaboInstance{}, ErrVMNotFound
	}
	return instances[0], nil
}

// snapshot returns the ID of the snapshot with that name, or "" when there is none.
func (c *contabo) snapshot(ctx context.Context, ref, name string) (string, error) {
	path, err := instancePath(ref)
	if err != nil {
		return "", err
	}
	var snapshots []contaboSnapshot
	// The filter also finds names that only contain this one.
	query := url.Values{"name": {name}, "size": {strconv.Itoa(contaboPageSize)}}
	if _, err := c.do(ctx, http.MethodGet, path+"/snapshots?"+query.Encode(), nil, &snapshots); err != nil {
		return "", instanceError(err)
	}
	for _, s := range snapshots {
		if s.Name == name {
			return s.SnapshotID, nil
		}
	}
	return "", nil
}

func (c *contabo) HasSnapshot(ctx context.Context, ref, name string) (bool, error) {
	id, err := c.snapshot(ctx, ref, name)
	return id != "", err
}

func (c *contabo) ListSnapshots(ctx context.Context, ref string) ([]Snapshot, error) {
	path, err := instancePath(ref)
	if err != nil {
		return nil, err
	}
	found, err := contaboList[contaboSnapshot](ctx, c, path+"/snapshots")
	if err != nil {
		return nil, instanceError(err)
	}
	snapshots := make([]Snapshot, len(found))
	for i, s := range found {
		snapshots[i] = Snapshot{ID: s.SnapshotID, Name: s.Name, Description: strings.TrimSpace(s.Description)}
		// A date that cannot be read is left out.
		snapshots[i].CreatedAt, _ = time.Parse(time.RFC3339, s.CreatedDate)
		snapshots[i].ExpiresAt, _ = time.Parse(time.RFC3339, s.AutoDeleteDate)
	}
	return snapshots, nil
}

// timedOut reports whether Contabo did not answer in time. It may still carry the request out.
func timedOut(ctx context.Context, err error) bool {
	var timeout interface{ Timeout() bool }
	return ctx.Err() == nil && errors.As(err, &timeout) && timeout.Timeout()
}

func (c *contabo) StartSnapshot(ctx context.Context, ref, name, description string) (string, error) {
	path, err := instancePath(ref)
	if err != nil {
		return "", err
	}
	// Otherwise a timeout below could just as well come from signing in.
	if err := c.signIn(ctx); err != nil {
		return "", err
	}
	_, err = c.do(ctx, http.MethodPost, path+"/snapshots", map[string]string{"name": name, "description": description}, nil)
	switch {
	case errors.Is(err, errContaboNotFound):
		return "", ErrVMNotFound
	case err != nil && !timedOut(ctx, err):
		return "", fmt.Errorf("%w. The plan of a VPS limits how many snapshots it can have, so an older one may have to be deleted first", err)
	}
	return "create " + ref + " " + name, nil
}

func (c *contabo) StartDelete(ctx context.Context, ref, name string) (string, error) {
	path, err := instancePath(ref)
	if err != nil {
		return "", err
	}
	id, err := c.snapshot(ctx, ref, name)
	if err != nil {
		return "", err
	}
	if id != "" {
		_, err = c.do(ctx, http.MethodDelete, path+"/snapshots/"+url.PathEscape(id), nil, nil)
		if err != nil && !errors.Is(err, errContaboNotFound) && !timedOut(ctx, err) {
			return "", err
		}
	}
	return "delete " + ref + " " + name, nil
}

func (c *contabo) StartRollback(ctx context.Context, ref, snapshotID string, _ bool) (string, error) {
	path, err := instancePath(ref)
	if err != nil {
		return "", err
	}
	// Otherwise a timeout below could just as well come from signing in.
	if err := c.signIn(ctx); err != nil {
		return "", err
	}
	_, err = c.do(ctx, http.MethodPost, path+"/snapshots/"+url.PathEscape(snapshotID)+"/rollback", struct{}{}, nil)
	switch {
	case errors.Is(err, errContaboNotFound):
		return "", ErrSnapshotNotFound
	case err != nil && !timedOut(ctx, err):
		return "", err
	}
	return "rollback " + ref + " " + strconv.FormatInt(time.Now().Unix(), 10), nil
}

func (c *contabo) PowerOn(ctx context.Context, ref string) (bool, error) {
	path, err := instancePath(ref)
	if err != nil {
		return false, err
	}
	instance, err := c.instance(ctx, path)
	if err != nil || instance.Status == "running" {
		return err == nil, err
	}
	_, err = c.do(ctx, http.MethodPost, path+"/actions/start", nil, nil)
	return false, instanceError(err)
}

func (c *contabo) TaskDone(ctx context.Context, task string) (bool, error, error) {
	parts := strings.SplitN(task, " ", 3)
	if len(parts) != 3 {
		return false, nil, fmt.Errorf("unexpected Contabo task %q", task)
	}
	if parts[0] == "rollback" {
		started, err := strconv.ParseInt(parts[2], 10, 64)
		return err == nil && time.Since(time.Unix(started, 0)) >= contaboRollbackTime, nil, err
	}
	exists, err := c.HasSnapshot(ctx, parts[1], parts[2])
	return err == nil && exists == (parts[0] == "create"), nil, err
}
