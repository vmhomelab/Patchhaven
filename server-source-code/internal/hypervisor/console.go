package hypervisor

import (
	"context"
	"crypto/sha1" // #nosec G505 -- older versions of vSphere only name this hash
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/vnc"
	"github.com/gorilla/websocket"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/types"
)

const (
	consoleHandshakeTimeout = 15 * time.Second
	// VNC uses no more than this many characters of a password.
	vncPasswordLength = 8
)

var (
	// ErrNoConsole means that the provider offers no console through its API.
	ErrNoConsole = errors.New("Contabo offers no access to the console through its API. Enter the VNC address under VNC settings. You find it in the Customer Control Panel under VNC Control") //nolint:staticcheck // a name
	// ErrVMOff means that the VM is not running, so there is no screen to show.
	ErrVMOff = errors.New("the VM is switched off")
)

// Console is the open screen of a VM. Conn carries the VNC protocol (RFB).
type Console struct {
	Conn io.ReadWriteCloser
	// Password is what the VNC server asks for. It is only valid for this connection, and
	// empty when none is needed.
	Password string
}

func dialConsole(ctx context.Context, target string, header http.Header, transport *http.Transport, tlsConf *tls.Config) (*websocket.Conn, *http.Response, error) {
	dialer := websocket.Dialer{
		NetDialContext:   transport.DialContext,
		TLSClientConfig:  tlsConf,
		HandshakeTimeout: consoleHandshakeTimeout,
		Subprotocols:     []string{"binary"},
	}
	conn, resp, err := dialer.DialContext(ctx, target, header)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	return conn, resp, err
}

// OpenConsole needs the privilege VM.Console.
func (p *proxmox) OpenConsole(ctx context.Context, ref string) (*Console, error) {
	g, err := p.guest(ctx, ref)
	if err != nil {
		return nil, err
	}
	if g.Status == "stopped" {
		return nil, ErrVMOff
	}
	form := url.Values{"websocket": {"1"}}
	if g.Type == "qemu" {
		form.Set("generate-password", "1")
	}
	var proxy struct {
		Port     json.Number `json:"port"` // some versions send a string
		Ticket   string      `json:"ticket"`
		Password string      `json:"password"`
	}
	if err := p.do(ctx, http.MethodPost, g.path()+"/vncproxy", form, &proxy); err != nil {
		return nil, err
	}
	if proxy.Password == "" {
		// Containers use the ticket as the password.
		proxy.Password = proxy.Ticket[:min(len(proxy.Ticket), vncPasswordLength)]
	}
	target := "wss" + strings.TrimPrefix(p.base, "https") + g.path() + "/vncwebsocket?" +
		url.Values{"port": {proxy.Port.String()}, "vncticket": {proxy.Ticket}}.Encode()
	transport := p.http.Transport.(*http.Transport)
	conn, resp, err := dialConsole(ctx, target, http.Header{"Authorization": {p.token}}, transport, transport.TLSClientConfig)
	if errors.Is(err, websocket.ErrBadHandshake) && resp != nil {
		return nil, proxmoxError("the console was refused: " + resp.Status)
	}
	if err != nil {
		return nil, err
	}
	return &Console{Conn: vnc.OverWebSocket(conn), Password: proxy.Password}, nil
}

// OpenConsole needs the privilege "Console interaction". The screen comes from the ESXi server
// the VM runs on, also when the connection is to a vCenter.
func (v *vsphere) OpenConsole(ctx context.Context, ref string) (*Console, error) {
	ticket, err := object.NewVirtualMachine(v.client, v.ref(ref)).AcquireTicket(ctx, string(types.VirtualMachineTicketTypeWebmks))
	if err != nil {
		return nil, vsphereError(err)
	}
	server := v.client.URL()
	host, port := server.Hostname(), server.Port()
	tlsConf := v.guarded.TLSClientConfig
	if ticket.Host != "" {
		host, port = ticket.Host, ""
		if named := ticketTLS(ticket); named != nil {
			tlsConf = named
		} else if host != server.Hostname() {
			tlsConf = TLSConfig("", host)
		}
	}
	if ticket.Port != 0 {
		port = strconv.Itoa(int(ticket.Port))
	}
	if port == "" {
		port = "443"
	}
	address := net.JoinHostPort(host, port)
	conn, resp, err := dialConsole(ctx, "wss://"+address+"/ticket/"+url.PathEscape(ticket.Ticket), nil, v.guarded, tlsConf)
	if errors.Is(err, websocket.ErrBadHandshake) && resp != nil {
		return nil, fmt.Errorf("the ESXi server %s refused the console: %s", host, resp.Status)
	}
	if err != nil {
		return nil, fmt.Errorf("the ESXi server %s cannot be reached for the console: %w", host, err)
	}
	return &Console{Conn: vnc.OverWebSocket(conn)}, nil
}

// ticketTLS accepts only the certificate that the ticket names. It returns nil without one.
func ticketTLS(ticket *types.VirtualMachineTicket) *tls.Config {
	var accepts []func(der []byte) bool
	add := func(sum func([]byte) []byte, thumbprint string) {
		want := strings.ToLower(strings.ReplaceAll(thumbprint, ":", ""))
		accepts = append(accepts, func(der []byte) bool { return hex.EncodeToString(sum(der)) == want })
	}
	sha256Sum := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	for _, t := range ticket.CertThumbprintList {
		switch strings.ReplaceAll(strings.ToLower(t.HashAlgorithm), "-", "") {
		case "sha256", "":
			add(sha256Sum, t.Thumbprint)
		case "sha512":
			add(func(b []byte) []byte { s := sha512.Sum512(b); return s[:] }, t.Thumbprint)
		}
	}
	if block, _ := pem.Decode([]byte(ticket.SslCertificate)); block != nil {
		add(sha256Sum, hex.EncodeToString(sha256Sum(block.Bytes)))
	}
	if len(accepts) == 0 && ticket.SslThumbprint != "" {
		add(func(b []byte) []byte { s := sha1.Sum(b); return s[:] }, ticket.SslThumbprint) // #nosec G401 -- see the import
	}
	if len(accepts) == 0 {
		return nil
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection does the verification
		VerifyConnection: func(cs tls.ConnectionState) error {
			for _, accept := range accepts {
				if accept(cs.PeerCertificates[0].Raw) {
					return nil
				}
			}
			return errors.New("its certificate is not the one that vSphere named")
		},
	}
}

func (c *contabo) OpenConsole(context.Context, string) (*Console, error) { return nil, ErrNoConsole }
