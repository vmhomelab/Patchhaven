// Package vnc connects to VNC servers (RFC 6143) and signs in to them, so that a saved password
// never reaches the browser.
package vnc

import (
	"bytes"
	"context"
	"crypto/des" // #nosec G502 -- VNC authentication is defined with DES
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/netguard"
	"github.com/gorilla/websocket"
)

const (
	signInTimeout = 15 * time.Second
	bannerLength  = 12
	maxReason     = 1024

	typeNone = 1
	typeVNC  = 2
)

var (
	// ErrNotVNC means that something else answers at the address.
	ErrNotVNC = errors.New("no VNC server answers at this address")
	// ErrPassword means that the server refused the saved password.
	ErrPassword = errors.New("the VNC server refused the saved password")
	// ErrMethod means that a password alone is not enough to sign in.
	ErrMethod = errors.New("the VNC server wants another sign-in than a password. Save the address without a password and enter the credentials when you connect")
)

// Dial connects to a VNC server. With a password it signs in, and whoever uses the connection
// then finds a server that wants no password. Without one the user signs in.
func Dial(ctx context.Context, address, password string) (io.ReadWriteCloser, error) {
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	transport := netguard.GuardedLocalClient(signInTimeout).Transport.(*http.Transport)
	conn, err := transport.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("the VNC server cannot be reached: %w", err)
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	greeted, err := greet(conn, password)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return greeted, nil
}

// session is a connection that begins with something already read from it.
type session struct {
	net.Conn
	first io.Reader
}

func (s *session) Read(b []byte) (int, error) { return s.first.Read(b) }

// signedIn plays a server without a password for the client: it says the version, and once the
// client has answered with its own, that there is one security type, which is none, and that the
// sign-in has worked. The answers of the client, a version and the type, are dropped.
type signedIn struct {
	net.Conn
	first    io.Reader
	finished bool          // first is the last part before the connection itself
	answered chan struct{} // closed once the client has sent its version, or on Close
	once     sync.Once
	received int
}

func newSignedIn(conn net.Conn) *signedIn {
	return &signedIn{Conn: conn, first: strings.NewReader("RFB 003.008\n"), answered: make(chan struct{})}
}

func (s *signedIn) Read(b []byte) (int, error) {
	n, err := s.first.Read(b)
	if !errors.Is(err, io.EOF) {
		return n, err
	}
	if s.finished {
		return s.Conn.Read(b)
	}
	<-s.answered
	s.finished = true
	s.first = bytes.NewReader([]byte{1, typeNone, 0, 0, 0, 0})
	return s.first.Read(b)
}

func (s *signedIn) Write(b []byte) (int, error) {
	skip := min(bannerLength+1-s.received, len(b))
	s.received += skip
	if s.received >= bannerLength {
		s.once.Do(func() { close(s.answered) })
	}
	if skip == len(b) {
		return skip, nil
	}
	n, err := s.Conn.Write(b[skip:])
	return skip + n, err
}

func (s *signedIn) Close() error {
	s.once.Do(func() { close(s.answered) })
	return s.Conn.Close()
}

// greet also makes sure that it is a VNC server, because users choose the address.
func greet(conn net.Conn, password string) (io.ReadWriteCloser, error) {
	banner := make([]byte, bannerLength)
	if _, err := io.ReadFull(conn, banner); err != nil || !bytes.HasPrefix(banner, []byte("RFB ")) || banner[bannerLength-1] != '\n' {
		return nil, ErrNotVNC
	}
	if password == "" {
		return &session{Conn: conn, first: io.MultiReader(bytes.NewReader(banner), conn)}, nil
	}
	if err := signIn(conn, string(banner[4:11]), password); err != nil {
		if _, ok := errors.AsType[net.Error](err); ok || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("the VNC server ended the sign-in: %w", err)
		}
		return nil, err
	}
	return newSignedIn(conn), nil
}

func signIn(conn net.Conn, version, password string) error {
	reply := "003.008"
	switch {
	case version < "003.007":
		reply = "003.003"
	case version < "003.008":
		reply = "003.007"
	}
	if _, err := io.WriteString(conn, "RFB "+reply+"\n"); err != nil {
		return err
	}
	var chosen byte
	if reply == "003.003" {
		// The server decides.
		kind, err := readUint32(conn)
		if err != nil {
			return err
		}
		if kind == 0 {
			return refusal(conn)
		}
		if kind != typeNone && kind != typeVNC {
			return ErrMethod
		}
		chosen = byte(kind)
	} else {
		count := make([]byte, 1)
		if _, err := io.ReadFull(conn, count); err != nil {
			return err
		}
		if count[0] == 0 {
			return refusal(conn)
		}
		kinds := make([]byte, count[0])
		if _, err := io.ReadFull(conn, kinds); err != nil {
			return err
		}
		switch {
		case slices.Contains(kinds, typeVNC):
			chosen = typeVNC
		case slices.Contains(kinds, typeNone):
			chosen = typeNone
		default:
			return ErrMethod
		}
		if _, err := conn.Write([]byte{chosen}); err != nil {
			return err
		}
	}
	if chosen == typeVNC {
		challenge := make([]byte, 2*des.BlockSize)
		if _, err := io.ReadFull(conn, challenge); err != nil {
			return err
		}
		answer, err := respond(challenge, password)
		if err != nil {
			return err
		}
		if _, err := conn.Write(answer); err != nil {
			return err
		}
	} else if reply != "003.008" {
		return nil // older versions send no result without a password
	}
	result, err := readUint32(conn)
	if err != nil {
		return err
	}
	if result != 0 {
		return ErrPassword
	}
	return nil
}

func readUint32(r io.Reader) (n uint32, err error) {
	err = binary.Read(r, binary.BigEndian, &n)
	return n, err
}

// refusal reads why the server does not want the connection, such as too many wrong passwords.
func refusal(conn net.Conn) error {
	length, err := readUint32(conn)
	if err != nil {
		return err
	}
	reason := make([]byte, min(length, maxReason))
	if _, err := io.ReadFull(conn, reason); err != nil {
		return err
	}
	return fmt.Errorf("the VNC server refused the connection: %s", strings.ToValidUTF8(string(reason), ""))
}

// respond encrypts the challenge with the first 8 characters of the password. VNC uses the bits
// of each byte of the key in reverse order.
func respond(challenge []byte, password string) ([]byte, error) {
	key := make([]byte, des.BlockSize)
	copy(key, password)
	for i := range key {
		key[i] = bits.Reverse8(key[i])
	}
	block, err := des.NewCipher(key) // #nosec G405 -- see the import
	if err != nil {
		return nil, err
	}
	answer := make([]byte, len(challenge))
	for i := 0; i < len(challenge); i += des.BlockSize {
		block.Encrypt(answer[i:], challenge[i:])
	}
	return answer, nil
}

// webSocket carries the protocol in binary messages.
type webSocket struct {
	*websocket.Conn
	message io.Reader
}

// OverWebSocket makes a stream of a WebSocket.
func OverWebSocket(conn *websocket.Conn) io.ReadWriteCloser { return &webSocket{Conn: conn} }

func (w *webSocket) Read(b []byte) (int, error) {
	for {
		if w.message == nil {
			_, message, err := w.NextReader()
			if err != nil {
				return 0, err
			}
			w.message = message
		}
		n, err := w.message.Read(b)
		if errors.Is(err, io.EOF) {
			w.message, err = nil, nil
		}
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func (w *webSocket) Write(b []byte) (int, error) {
	if err := w.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// NormalizeAddress completes what a user typed into host:port. The usual port is 5900.
func NormalizeAddress(raw string) (string, error) {
	invalid := errors.New("enter the address of the VNC server, such as 203.0.113.5:5900")
	raw = strings.TrimSpace(raw)
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host, port = strings.Trim(raw, "[]"), "5900"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || host == "" || len(host) > 253 || strings.ContainsAny(host, " /@?#%[]") {
		return "", invalid
	}
	address := net.JoinHostPort(host, port)
	if err := netguard.ValidateLocalURL("https://" + address); err != nil {
		return "", invalid
	}
	return address, nil
}
