// Package contabotest is a small stand-in for the Contabo API.
package contabotest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Taken is when every snapshot was taken, according to the server.
var Taken = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

// The credentials the server accepts.
const (
	ClientID     = "INT-1"
	ClientSecret = "client-secret"
	Username     = "api@example.com"
	Password     = "api-password"
)

// Instance is a VPS.
type Instance struct {
	ID          int64
	DisplayName string
	MAC         string
	Snapshots   []Snapshot
	Off         bool
	// RolledBackTo is the ID of the snapshot the VPS was last returned to.
	RolledBackTo string
}

// Snapshot is a snapshot of a VPS.
type Snapshot struct {
	ID          string    `json:"snapshotId"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Created     time.Time `json:"createdDate"`
	AutoDelete  time.Time `json:"autoDeleteDate"`
}

// Server is the stand-in. Hold Mu to change it.
type Server struct {
	*httptest.Server
	Mu        sync.Mutex
	Instances []*Instance
	// Limit is how many snapshots an instance can have.
	Limit int
	// PageSize caps what a client asks for.
	PageSize int
	// Hold carries out what is asked for only once it is false again.
	Hold bool
	// Busy refuses that many requests, because there were too many.
	Busy    int
	SignIns int
	waiting []func()
	next    int
}

// New starts a server with a self-signed certificate, stopped when the test ends.
func New(t testing.TB, instances ...*Instance) *Server {
	s := &Server{Instances: instances, Limit: 2, PageSize: 100}
	s.Server = httptest.NewTLSServer(s.Handler())
	t.Cleanup(s.Close)
	return s
}

// Fingerprint is the SHA-256 hash of the certificate.
func (s *Server) Fingerprint() string {
	sum := sha256.Sum256(s.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// Handler serves the part of the API that Patchhaven uses.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/realms/contabo/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		s.SignIns++
		if r.FormValue("grant_type") != "password" || r.FormValue("client_id") != ClientID || r.FormValue("client_secret") != ClientSecret ||
			r.FormValue("username") != Username || r.FormValue("password") != Password {
			answer(w, http.StatusUnauthorized, map[string]any{"error": "invalid_grant"})
			return
		}
		answer(w, http.StatusOK, map[string]any{"access_token": "token", "expires_in": 300})
	})
	const one = "/v1/compute/instances/{id}"
	mux.HandleFunc("GET /v1/compute/instances", s.api(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.FormValue("page"))
		size, _ := strconv.Atoi(r.FormValue("size"))
		size = min(size, s.PageSize)
		start := min((page-1)*size, len(s.Instances))
		data := []any{}
		for _, i := range s.Instances[start:min(start+size, len(s.Instances))] {
			data = append(data, i.json())
		}
		answer(w, http.StatusOK, map[string]any{"data": data, "_pagination": map[string]int{"totalPages": (len(s.Instances) + size - 1) / size}})
	}))
	mux.HandleFunc("GET "+one, s.instance(func(w http.ResponseWriter, _ *http.Request, i *Instance) {
		answer(w, http.StatusOK, map[string]any{"data": []any{i.json()}})
	}))
	mux.HandleFunc("GET "+one+"/snapshots", s.instance(func(w http.ResponseWriter, r *http.Request, i *Instance) {
		data := []Snapshot{}
		for _, snap := range i.Snapshots {
			if strings.Contains(snap.Name, r.FormValue("name")) {
				data = append(data, snap)
			}
		}
		answer(w, http.StatusOK, map[string]any{"data": data, "_pagination": map[string]int{"totalPages": 1}})
	}))
	mux.HandleFunc("POST "+one+"/snapshots", s.instance(func(w http.ResponseWriter, r *http.Request, i *Instance) {
		var body struct{ Name, Description string }
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Name == "" || len(body.Name) > 30 || len(body.Description) > 255 {
			fail(w, http.StatusBadRequest, "Invalid name")
			return
		}
		if len(i.Snapshots) >= s.Limit {
			fail(w, http.StatusBadRequest, "Too many snapshots")
			return
		}
		s.next++
		snap := Snapshot{ID: fmt.Sprintf("snap%d", s.next), Name: body.Name, Description: body.Description, Created: Taken, AutoDelete: Taken.AddDate(0, 0, 30)}
		s.carryOut(func() { i.Snapshots = append(i.Snapshots, snap) })
		answer(w, http.StatusCreated, map[string]any{"data": []Snapshot{snap}})
	}))
	mux.HandleFunc("DELETE "+one+"/snapshots/{snapshot}", s.instance(func(w http.ResponseWriter, r *http.Request, i *Instance) {
		id := r.PathValue("snapshot")
		named := func(snap Snapshot) bool { return snap.ID == id }
		if !slices.ContainsFunc(i.Snapshots, named) {
			fail(w, http.StatusNotFound, "Snapshot not found")
			return
		}
		s.carryOut(func() { i.Snapshots = slices.DeleteFunc(i.Snapshots, named) })
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST "+one+"/snapshots/{snapshot}/rollback", s.instance(func(w http.ResponseWriter, r *http.Request, i *Instance) {
		at := slices.IndexFunc(i.Snapshots, func(snap Snapshot) bool { return snap.ID == r.PathValue("snapshot") })
		if at < 0 {
			fail(w, http.StatusNotFound, "Snapshot not found")
			return
		}
		if json.NewDecoder(r.Body).Decode(&struct{}{}) != nil {
			fail(w, http.StatusBadRequest, "Unexpected end of JSON input")
			return
		}
		i.Snapshots, i.RolledBackTo, i.Off = i.Snapshots[:at+1], i.Snapshots[at].ID, true
		answer(w, http.StatusOK, map[string]any{"data": []any{}})
	}))
	mux.HandleFunc("POST "+one+"/actions/start", s.instance(func(w http.ResponseWriter, _ *http.Request, i *Instance) {
		i.Off = false
		answer(w, http.StatusCreated, map[string]any{"data": []any{}})
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Mu.Lock()
		defer s.Mu.Unlock()
		if !s.Hold {
			for _, f := range s.waiting {
				f()
			}
			s.waiting = nil
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) carryOut(f func()) {
	if s.Hold {
		s.waiting = append(s.waiting, f)
		return
	}
	f()
}

func (s *Server) api(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, idErr := uuid.Parse(r.Header.Get("x-request-id"))
		switch {
		case r.Header.Get("Authorization") != "Bearer token":
			fail(w, http.StatusUnauthorized, "Unauthorized")
		case idErr != nil:
			fail(w, http.StatusBadRequest, "x-request-id is missing")
		case s.Busy > 0:
			s.Busy--
			fail(w, http.StatusTooManyRequests, "Too many requests")
		default:
			next(w, r)
		}
	}
}

func (s *Server) instance(next func(http.ResponseWriter, *http.Request, *Instance)) http.HandlerFunc {
	return s.api(func(w http.ResponseWriter, r *http.Request) {
		for _, i := range s.Instances {
			if strconv.FormatInt(i.ID, 10) == r.PathValue("id") {
				next(w, r, i)
				return
			}
		}
		fail(w, http.StatusNotFound, "Instance not found")
	})
}

func (i *Instance) json() map[string]any {
	status := "running"
	if i.Off {
		status = "stopped"
	}
	return map[string]any{"status": status, "instanceId": i.ID, "name": fmt.Sprintf("vmi%d", i.ID), "displayName": i.DisplayName, "macAddress": i.MAC}
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, message string) {
	answer(w, status, map[string]any{"statusCode": status, "message": message})
}
