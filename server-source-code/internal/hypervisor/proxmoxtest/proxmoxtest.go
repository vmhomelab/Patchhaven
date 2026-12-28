// Package proxmoxtest is a small stand-in for the Proxmox VE API.
package proxmoxtest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Taken is when every snapshot was taken, according to the server.
var Taken = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

// The API token the server accepts.
const (
	TokenID = "patchmon@pve!snapshots"
	Secret  = "0b5a9f4e-1111-2222-3333-444455556666"
	// Password is what vncproxy generates for VMs.
	Password = "s3cr3t!x"
)

// Guest is a VM or a container.
type Guest struct {
	Node      string
	Type      string // qemu or lxc
	Name      string
	MAC       string
	Template  bool
	Lock      string // such as "backup"
	Snapshots []string
	Off       bool
}

type task struct {
	end    func() string
	result string
}

// Server is the stand-in. Hold Mu to change Guests.
type Server struct {
	*httptest.Server
	Mu     sync.Mutex
	Guests map[int]*Guest
	// Hold keeps tasks running.
	Hold bool
	// Fail makes tasks end with this error.
	Fail string
	// Old is a version that cannot start a VM after a rollback.
	Old bool
	// NoStart means that the account may not start VMs.
	NoStart bool
	// Rollbacks are the snapshots that VMs were returned to, such as "100 before".
	Rollbacks []string
	// VNC connects to the screen of a VM. The password is empty for containers, which use the
	// first characters of the ticket. Without VNC the console sends back what it receives.
	VNC func(password string) (net.Conn, error)

	tasks    map[string]*task
	consoles map[string]string // VNC password by path, port and ticket
}

// New starts a server with a self-signed certificate, stopped when the test ends.
func New(t testing.TB, guests map[int]*Guest) *Server {
	s := &Server{Guests: guests, tasks: map[string]*task{}}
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
	if s.tasks == nil {
		s.tasks = map[string]*task{}
	}
	s.consoles = map[string]string{}
	const guest = "/api2/json/nodes/{node}/{type}/{vmid}"
	mux.HandleFunc("GET /api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		list := []map[string]any{}
		for id, g := range s.Guests {
			status, template := "running", 0
			if g.Off {
				status = "stopped"
			}
			if g.Template {
				template = 1
			}
			list = append(list, map[string]any{"vmid": id, "node": g.Node, "type": g.Type, "name": g.Name, "template": template, "status": status})
		}
		reply(w, list)
	})
	mux.HandleFunc("GET "+guest+"/config", s.guest(func(w http.ResponseWriter, _ *http.Request, g *Guest) {
		net := "virtio=" + g.MAC + ",bridge=vmbr0,firewall=1"
		if g.Type == "lxc" {
			net = "name=eth0,bridge=vmbr0,hwaddr=" + g.MAC + ",ip=dhcp,type=veth"
		}
		reply(w, map[string]any{"name": g.Name, "memory": 2048, "net0": net})
	}))
	mux.HandleFunc("GET "+guest+"/snapshot", s.guest(func(w http.ResponseWriter, _ *http.Request, g *Guest) {
		list := []map[string]any{{"name": "current"}}
		for _, name := range g.Snapshots {
			list = append(list, map[string]any{"name": name, "description": "about " + name + "\n", "snaptime": Taken.Unix()})
		}
		reply(w, list)
	}))
	mux.HandleFunc("POST "+guest+"/snapshot", s.guest(func(w http.ResponseWriter, r *http.Request, g *Guest) {
		name := r.FormValue("snapname")
		s.start(w, g, func() { g.Snapshots = append(g.Snapshots, name) })
	}))
	mux.HandleFunc("DELETE "+guest+"/snapshot/{name}", s.guest(func(w http.ResponseWriter, r *http.Request, g *Guest) {
		name := r.PathValue("name")
		s.start(w, g, func() { g.Snapshots = slices.DeleteFunc(g.Snapshots, func(n string) bool { return n == name }) })
	}))
	mux.HandleFunc("POST "+guest+"/snapshot/{name}/rollback", s.guest(func(w http.ResponseWriter, r *http.Request, g *Guest) {
		if s.Old && r.FormValue("start") != "" {
			http.Error(w, `{"data":null,"errors":{"start":"property is not defined in schema and the schema does not allow additional properties"}}`, http.StatusBadRequest)
			return
		}
		off := r.FormValue("start") == ""
		s.start(w, g, func() {
			s.Rollbacks = append(s.Rollbacks, r.PathValue("vmid")+" "+r.PathValue("name"))
			g.Off = off
		})
	}))
	mux.HandleFunc("GET "+guest+"/status/current", s.guest(func(w http.ResponseWriter, _ *http.Request, g *Guest) {
		status := "running"
		if g.Off {
			status = "stopped"
		}
		reply(w, map[string]any{"status": status})
	}))
	mux.HandleFunc("POST "+guest+"/status/start", s.guest(func(w http.ResponseWriter, _ *http.Request, g *Guest) {
		if s.NoStart {
			http.Error(w, `{"data":null,"message":"Permission check failed (/vms, VM.PowerMgmt)"}`, http.StatusForbidden)
			return
		}
		s.start(w, g, func() {})
		g.Off = false
	}))
	mux.HandleFunc("GET /api2/json/nodes/{node}/tasks/{upid}/status", func(w http.ResponseWriter, r *http.Request) {
		t := s.tasks[r.PathValue("upid")]
		switch {
		case t == nil:
			fail(w, "no such task")
		case s.Hold && t.result == "":
			reply(w, map[string]any{"status": "running"})
		default:
			if t.result == "" {
				t.result = t.end()
			}
			reply(w, map[string]any{"status": "stopped", "exitstatus": t.result})
		}
	})
	mux.HandleFunc("POST "+guest+"/vncproxy", s.guest(func(w http.ResponseWriter, r *http.Request, g *Guest) {
		ticket := fmt.Sprintf("PVEVNC:%08X::a+b/c==", len(s.consoles)+1)
		out := map[string]any{"port": "5900", "ticket": ticket}
		password := ""
		if r.FormValue("generate-password") != "" {
			if g.Type == "lxc" {
				http.Error(w, `{"data":null,"errors":{"generate-password":"property is not defined in schema"}}`, http.StatusBadRequest)
				return
			}
			password = Password
			out["password"] = password
		}
		s.consoles[strings.TrimSuffix(r.URL.Path, "/vncproxy")+" 5900 "+ticket] = password
		reply(w, out)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Mu.Lock()
		defer s.Mu.Unlock()
		if r.Header.Get("Authorization") != "PVEAPIToken="+TokenID+"="+Secret {
			http.Error(w, "", http.StatusUnauthorized)
			return
		}
		if path, ok := strings.CutSuffix(r.URL.Path, "/vncwebsocket"); ok {
			key := path + " " + r.FormValue("port") + " " + r.FormValue("vncticket")
			password, known := s.consoles[key]
			delete(s.consoles, key)
			if !known {
				http.Error(w, "", http.StatusUnauthorized)
				return
			}
			// It lasts, so it must not hold the lock.
			s.Mu.Unlock()
			s.console(w, r, password)
			s.Mu.Lock()
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) console(w http.ResponseWriter, r *http.Request, password string) {
	upgrader := websocket.Upgrader{Subprotocols: []string{"binary"}}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = ws.Close() }()
	if s.VNC == nil {
		for {
			kind, b, err := ws.ReadMessage()
			if err != nil || ws.WriteMessage(kind, b) != nil {
				return
			}
		}
	}
	vnc, err := s.VNC(password)
	if err != nil {
		return
	}
	defer func() { _ = vnc.Close() }()
	go func() {
		defer func() { _ = vnc.Close() }()
		for {
			_, b, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if _, err := vnc.Write(b); err != nil {
				return
			}
		}
	}()
	b := make([]byte, 64<<10)
	for {
		n, err := vnc.Read(b)
		if err != nil || ws.WriteMessage(websocket.BinaryMessage, b[:n]) != nil {
			return
		}
	}
}

func (s *Server) guest(next func(http.ResponseWriter, *http.Request, *Guest)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("vmid"))
		g := s.Guests[id]
		if g == nil || g.Node != r.PathValue("node") || g.Type != r.PathValue("type") {
			fail(w, "Configuration file does not exist")
			return
		}
		next(w, r, g)
	}
}

func (s *Server) start(w http.ResponseWriter, g *Guest, apply func()) {
	upid := fmt.Sprintf("UPID:%s:%08X:0:0:qmsnapshot:100:%s:", g.Node, len(s.tasks)+1, TokenID)
	s.tasks[upid] = &task{end: func() string {
		switch {
		case g.Lock != "":
			return "VM is locked (" + g.Lock + ")"
		case s.Fail != "":
			return s.Fail
		}
		apply()
		return "OK"
	}}
	reply(w, upid)
}

func reply(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func fail(w http.ResponseWriter, message string) {
	http.Error(w, `{"data":null,"message":"`+message+`"}`, http.StatusInternalServerError)
}
