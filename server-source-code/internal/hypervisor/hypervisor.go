// Package hypervisor creates and deletes VM snapshots on Proxmox VE, VMware vSphere and at
// Contabo, and opens the console of VMs.
package hypervisor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/netguard"
)

// Kinds of hypervisor.
const (
	KindProxmox = "proxmox"
	KindVSphere = "vsphere"
	KindContabo = "contabo"
)

const requestTimeout = 30 * time.Second

var (
	// ErrVMNotFound means the VM does not exist or the account may not see it.
	ErrVMNotFound = errors.New("the VM no longer exists, or the account may not see it")
	// ErrSnapshotNotFound means that the VM does not have the snapshot.
	ErrSnapshotNotFound = errors.New("the snapshot no longer exists")
	// ErrBusy means another operation, such as a backup, currently locks the VM.
	ErrBusy = errors.New("the VM is locked by another operation")
)

// CertificateError means that the server's certificate is neither trusted nor the pinned one.
type CertificateError struct {
	Fingerprint string
	Subject     string
	NotAfter    time.Time
	// Changed is set when another certificate had been pinned.
	Changed bool
}

func (e *CertificateError) Error() string {
	if e.Changed {
		return "the certificate of the server has changed. Open the connection and confirm the new one"
	}
	return "the certificate of the server is not trusted"
}

// VM is a virtual machine or a container.
type VM struct {
	Ref  string
	Name string
	MACs []string
}

// Snapshot is a snapshot of a VM, whoever took it.
type Snapshot struct {
	// ID is what StartRollback wants. Names are not always unique.
	ID          string
	Name        string
	Description string
	CreatedAt   time.Time // zero when unknown
	// ExpiresAt is when the provider deletes it by itself, or zero.
	ExpiresAt time.Time
}

// Client talks to one hypervisor.
type Client interface {
	ListVMs(ctx context.Context) ([]VM, error)
	// VM returns ErrVMNotFound when there is none with that reference.
	VM(ctx context.Context, ref string) (VM, error)
	// StartSnapshot and StartDelete return a task to pass to TaskDone.
	StartSnapshot(ctx context.Context, ref, name, description string) (task string, err error)
	StartDelete(ctx context.Context, ref, name string) (task string, err error)
	HasSnapshot(ctx context.Context, ref, name string) (bool, error)
	ListSnapshots(ctx context.Context, ref string) ([]Snapshot, error)
	// StartRollback returns a VM to a snapshot and returns a task to pass to TaskDone. start asks
	// to start it afterwards as part of that, which not every server does: see PowerOn.
	StartRollback(ctx context.Context, ref, snapshotID string, start bool) (task string, err error)
	// PowerOn starts a VM that is off and does not wait for it. It reports whether the VM was
	// running already, so call it until it does.
	PowerOn(ctx context.Context, ref string) (running bool, err error)
	// TaskDone reports whether a task has ended. taskErr says why it failed, err why its
	// state could not be read.
	TaskDone(ctx context.Context, task string) (done bool, taskErr, err error)
	// OpenConsole opens the screen of a VM. Keep the client open as long as the console.
	OpenConsole(ctx context.Context, ref string) (*Console, error)
	Close()
}

// Config is what a connection needs.
type Config struct {
	Kind     string
	URL      string
	Username string // the token ID on Proxmox, the API user at Contabo
	Secret   string
	// ClientID and ClientSecret are only for Contabo.
	ClientID     string
	ClientSecret string
	// Fingerprint pins the certificate by its SHA-256 hash. Without one it must be valid.
	Fingerprint string
}

// NormalizeURL completes what a user typed into a base URL such as https://pve.lan:8006.
func NormalizeURL(kind, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("enter the address of the server, such as https://server.example.com")
	}
	if u.Scheme != "https" {
		return "", errors.New("the address must start with https://")
	}
	port := u.Port()
	if port == "" && kind == KindProxmox {
		port = "8006"
	}
	host := u.Hostname()
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	base := "https://" + host
	if u.User != nil {
		return "", errors.New("the address must not contain a user name")
	}
	if err := netguard.ValidateLocalURL(base); err != nil {
		return "", err
	}
	return base, nil
}

// Connect opens a connection. vSphere signs in at once, the others with the first request.
func Connect(ctx context.Context, cfg Config) (Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	switch cfg.Kind {
	case KindProxmox:
		return newProxmox(cfg, u), nil
	case KindVSphere:
		return newVSphere(ctx, cfg, u)
	case KindContabo:
		return newContabo(cfg, u), nil
	}
	return nil, fmt.Errorf("unknown kind of hypervisor %q", cfg.Kind)
}

func newHTTPClient(cfg Config, host string) *http.Client {
	return NewHTTPClient(requestTimeout, cfg.Fingerprint, host)
}

// NewHTTPClient returns a client for a server in the local network. Its certificate must be the
// one with the given SHA-256 fingerprint, or valid for the host when that is empty. Otherwise
// requests fail with a CertificateError.
func NewHTTPClient(timeout time.Duration, fingerprint, host string) *http.Client {
	client := netguard.GuardedLocalClient(timeout)
	client.Transport.(*http.Transport).TLSClientConfig = TLSConfig(fingerprint, host)
	return client
}

// TLSConfig checks the certificate itself, because servers at home usually have a self-signed one:
// it must be the pinned one, or valid when none is pinned.
func TLSConfig(pinned, host string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection does the verification
		VerifyConnection: func(cs tls.ConnectionState) error {
			leaf := cs.PeerCertificates[0]
			sum := sha256.Sum256(leaf.Raw)
			problem := &CertificateError{Fingerprint: hex.EncodeToString(sum[:]), Subject: leaf.Subject.String(), NotAfter: leaf.NotAfter, Changed: pinned != ""}
			if pinned != "" {
				if problem.Fingerprint == pinned {
					return nil
				}
				return problem
			}
			intermediates := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				intermediates.AddCert(c)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: intermediates}); err != nil {
				return problem
			}
			return nil
		},
	}
}
