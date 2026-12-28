package prtg

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtg/prtgtest"
)

func connect(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestPauseAndResume(t *testing.T) {
	srv := prtgtest.New(t, map[int64]*prtgtest.Device{2001: {Name: "web", Host: "10.0.0.5"}, 2002: {Name: "db", Host: "db.lan", Minutes: -1}})
	c := connect(t, Config{URL: srv.URL, APIKey: prtgtest.APIKey, Fingerprint: srv.Fingerprint()})
	ctx := context.Background()
	devices, err := c.Devices(ctx)
	if err != nil || len(devices) != 2 {
		t.Fatalf("devices = %v, %v", devices, err)
	}
	for _, d := range devices {
		if d.ID == 2001 && (d.Name != "web" || d.Address != "10.0.0.5" || d.Paused) || d.ID == 2002 && !d.Paused {
			t.Errorf("device = %+v", d)
		}
	}
	if err := c.Pause(ctx, 2001, 90*time.Minute, "Patching & more"); err != nil {
		t.Fatal(err)
	}
	if d := srv.Devices[2001]; d.Minutes != 90 || d.Message != "Patching & more" {
		t.Errorf("paused = %+v", d)
	}
	if err := c.Resume(ctx, 2001); err != nil || srv.Paused(2001) {
		t.Errorf("resume: %v", err)
	}
	var refused *RefusedError
	if err := c.Resume(ctx, 999); !errors.As(err, &refused) || !strings.Contains(err.Error(), "no object with the specified id") {
		t.Errorf("unknown device: %v", err)
	}
}

func TestConnectionProblems(t *testing.T) {
	srv := prtgtest.New(t, nil)
	var cert *hypervisor.CertificateError
	if _, err := connect(t, Config{URL: srv.URL, APIKey: prtgtest.APIKey}).Devices(context.Background()); !errors.As(err, &cert) || cert.Fingerprint != srv.Fingerprint() {
		t.Errorf("certificate: %v", err)
	}
	if _, err := connect(t, Config{URL: srv.URL, APIKey: "wrong", Fingerprint: srv.Fingerprint()}).Devices(context.Background()); err == nil || !strings.Contains(err.Error(), "refused the API key") {
		t.Errorf("wrong key: %v", err)
	}
	pin := srv.Fingerprint()
	url := srv.URL
	srv.Close()
	if _, err := connect(t, Config{URL: url, APIKey: "topsecret", Fingerprint: pin}).Devices(context.Background()); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Errorf("server away: %v", err)
	}
}

func TestAnswersOfOtherPages(t *testing.T) {
	for location, want := range map[string]string{
		"/public/login.htm?loginurl=x":        "refused the API key",
		"/error.htm?errormsg=Not%20allowed":   "PRTG: Not allowed",
		"/device.htm?id=2001&tabid=1":         "",
		"https://elsewhere.example.com":       "unexpected",
		"/error.htm?errorurl=/api/pause.htm&": "unexpected",
	} {
		srv := httptest.NewTLSServer(http.RedirectHandler(location, http.StatusFound))
		c := connect(t, Config{URL: srv.URL, APIKey: "k"})
		c.http = srv.Client()
		c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		err := c.Resume(context.Background(), 1)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", location, err)
		}
		srv.Close()
	}
	html := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	defer html.Close()
	c := connect(t, Config{URL: html.URL, APIKey: "k"})
	c.http = html.Client()
	if _, err := c.Devices(context.Background()); err == nil {
		t.Error("a web page passed as a list of devices")
	}
}
