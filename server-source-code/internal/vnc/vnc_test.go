package vnc

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// serve plays a VNC server that says and expects the given parts in turn, then echoes.
func serve(t *testing.T, parts ...string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		for i, part := range parts {
			if i%2 == 0 {
				_, _ = io.WriteString(c, part)
				continue
			}
			got := make([]byte, len(part))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != part {
				t.Errorf("part %d = %q, want %q", i, got, part)
				return
			}
		}
		_, _ = io.Copy(c, c)
	}()
	return l.Addr().String()
}

const (
	password  = "secret"
	challenge = "0123456789abcdef"
)

func answer(t *testing.T) string {
	a, err := respond([]byte(challenge), password)
	if err != nil {
		t.Fatal(err)
	}
	return string(a)
}

func TestSignIn(t *testing.T) {
	ok, failed := "\x00\x00\x00\x00", "\x00\x00\x00\x01"
	v3, v7, v8 := "RFB 003.003\n", "RFB 003.007\n", "RFB 003.008\n"
	for name, tc := range map[string]struct {
		parts []string
		want  string
	}{
		"password":         {[]string{v8, v8, "\x02\x10\x02", "\x02", challenge, answer(t), ok}, ""},
		"no password":      {[]string{v8, v8, "\x01\x01", "\x01", ok}, ""},
		"3.7 no password":  {[]string{v7, v7, "\x01\x01", "\x01"}, ""},
		"3.3":              {[]string{v3, v3, "\x00\x00\x00\x02" + challenge, answer(t), ok}, ""},
		"macOS":            {[]string{"RFB 003.889\n", v8, "\x03\x1e\x21\x02", "\x02", challenge, answer(t), ok}, ""},
		"wrong password":   {[]string{v8, v8, "\x01\x02", "\x02", challenge, answer(t), failed}, ErrPassword.Error()},
		"user name wanted": {[]string{v8, v8, "\x01\x1e"}, ErrMethod.Error()},
		"locked out":       {[]string{v8, v8, "\x00\x00\x00\x00\x08too many"}, "refused the connection: too many"},
		"not VNC":          {[]string{"SSH-2.0-OpenSSH_9.6\r\n"}, ErrNotVNC.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := Dial(t.Context(), serve(t, tc.parts...), password)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			// The client sees a server without a password, and its answers stay here.
			for _, step := range []struct{ read, write string }{{v8, v8}, {"\x01\x01" + ok, "\x01hel"}, {"hel", "lo"}, {"lo", ""}} {
				got := make([]byte, len(step.read))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != step.read {
					t.Fatalf("read %q, %v, want %q", got, err, step.read)
				}
				if n, err := io.WriteString(c, step.write); n != len(step.write) || err != nil {
					t.Fatalf("write = %d, %v", n, err)
				}
			}
		})
	}
}

func TestDialWithoutPasswordChangesNothing(t *testing.T) {
	c, err := Dial(t.Context(), serve(t, "RFB 003.008\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "RFB 003.008\n")
	got := make([]byte, 24)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, []byte("RFB 003.008\nRFB 003.008\n")) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := Dial(t.Context(), serve(t, "SSH-2.0-OpenSSH_9.6\r\n"), ""); !errors.Is(err, ErrNotVNC) {
		t.Errorf("SSH server: %v", err)
	}
}

func TestNormalizeAddress(t *testing.T) {
	for in, want := range map[string]string{
		" 203.0.113.5 ": "203.0.113.5:5900", "203.0.113.5:63011": "203.0.113.5:63011", "vnc.example.com": "vnc.example.com:5900",
		"[2001:db8::1]:5901": "[2001:db8::1]:5901", "2001:db8::1": "[2001:db8::1]:5900",
		"": "", ":5900": "", "a:0": "", "a:x": "", "http://a": "", "a/b": "", "169.254.169.254": "", "[fe80::1]": "",
	} {
		if got, err := NormalizeAddress(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q = %q, %v", in, got, err)
		}
	}
}
