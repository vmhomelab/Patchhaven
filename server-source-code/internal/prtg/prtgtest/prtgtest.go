// Package prtgtest is a small stand-in for the HTTP API of PRTG.
package prtgtest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
)

// APIKey is the key the server accepts.
const APIKey = "TESTKEY234567ABCDEFGHIJKLMNOP"

// Device is a device with its state.
type Device struct {
	Name string
	Host string
	// Minutes is how long the device is paused, -1 for good and 0 when it is not.
	Minutes int
	Message string
}

// Server is the stand-in. Hold Mu to change its fields.
type Server struct {
	*httptest.Server
	Mu      sync.Mutex
	Devices map[int64]*Device
	// ReadOnly refuses to pause and resume.
	ReadOnly bool
	// Down answers every request with an error.
	Down bool
	// SlowList, when set, holds back the list of all devices until it is closed.
	SlowList chan struct{}
	// Calls lists what was paused and resumed, such as "pause 2001".
	Calls []string
}

// New starts a server that ends with the test.
func New(t testing.TB, devices map[int64]*Device) *Server {
	s := &Server{Devices: devices}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// Fingerprint is the SHA-256 hash of the certificate.
func (s *Server) Fingerprint() string {
	sum := sha256.Sum256(s.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// Paused reports whether a device is paused.
func (s *Server) Paused(id int64) bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.Devices[id].Minutes != 0
}

func fail(w http.ResponseWriter, message string) {
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8" ?><prtg><version>24.4.102.1351</version><error>%s</error></prtg>`, message)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.Mu.Lock()
	slow := s.SlowList
	s.Mu.Unlock()
	if slow != nil && r.URL.Path == "/api/table.json" && q.Get("count") != "1" {
		select {
		case <-slow:
		case <-r.Context().Done():
			return
		}
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()
	switch {
	case s.Down:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case q.Get("apitoken") != APIKey:
		w.WriteHeader(http.StatusUnauthorized)
		return
	case r.URL.Path == "/api/table.json":
		s.table(w, q)
		return
	}
	id, _ := strconv.ParseInt(q.Get("id"), 10, 64)
	d := s.Devices[id]
	switch {
	case d == nil:
		fail(w, "Sorry, there is no object with the specified id.")
	case s.ReadOnly:
		fail(w, "Sorry, the selected object cannot be used here.")
	case r.URL.Path == "/api/pauseobjectfor.htm":
		d.Minutes, _ = strconv.Atoi(q.Get("duration"))
		d.Message = q.Get("pausemsg")
		s.Calls = append(s.Calls, fmt.Sprintf("pause %d", id))
	case r.URL.Path == "/api/pause.htm" && q.Get("action") == "1":
		d.Minutes, d.Message = 0, ""
		s.Calls = append(s.Calls, fmt.Sprintf("resume %d", id))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *Server) table(w http.ResponseWriter, q url.Values) {
	count, _ := strconv.Atoi(q.Get("count"))
	list := []map[string]any{}
	for id, d := range s.Devices {
		if len(list) == count || q.Has("filter_objid") && q.Get("filter_objid") != strconv.FormatInt(id, 10) {
			continue
		}
		status, raw := "Up", 3
		if d.Minutes < 0 {
			status, raw = "Paused  (paused)", 7
		} else if d.Minutes > 0 {
			status, raw = "Paused  (paused until)", 12
		}
		list = append(list, map[string]any{"objid": id, "device": d.Name, "host": d.Host, "group": "Servers", "status": status, "status_raw": raw})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"prtg-version": "24.4.102.1351", "treesize": len(s.Devices), "devices": list})
}
