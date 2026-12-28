package handler

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor/proxmoxtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/gorilla/websocket"
)

func TestHostVNC(t *testing.T) {
	f, snapshots := newVMSnapshotHandler(t)
	h := NewVMConsoleHandler(f.d, store.NewAuditLogsStore(f.d), snapshots.enc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.router.Get("/hosts/{hostId}/vnc", h.GetVNC)
	f.router.Put("/hosts/{hostId}/vnc", h.SetVNC)
	f.router.Delete("/hosts/{hostId}/vnc", h.DeleteVNC)
	f.router.Post("/host-vms/{hostId}/console", h.Open)
	host := f.host("ubuntu")
	path, open := "/hosts/"+host+"/vnc", "/host-vms/"+host+"/console"

	if out := f.want(http.StatusBadGateway, "POST", open, "boss", nil); !strings.Contains(out["error"].(string), "under VNC settings") {
		t.Errorf("without any source: %v", out)
	}
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("RFB 003.008\n"))
		}
	}()
	address := server.Addr().String()
	f.want(http.StatusBadRequest, "PUT", path, "boss", map[string]any{"address": "169.254.169.254"})
	f.want(http.StatusNotFound, "PUT", "/hosts/unknown/vnc", "boss", map[string]any{"address": address})
	f.want(http.StatusOK, "PUT", path, "boss", map[string]any{"address": address})
	if out := f.want(http.StatusOK, "POST", open, "boss", nil); out["source"] != address || out["password"] != "" {
		t.Errorf("session = %v", out)
	}

	f.want(http.StatusOK, "PUT", path, "boss", map[string]any{"address": address, "password": "secret"})
	var saved string
	if err := f.d.RawQueryRow(t.Context(), `SELECT password FROM host_vnc`).Scan(&saved); err != nil || saved == "" || strings.Contains(saved, "secret") {
		t.Errorf("stored password = %q, %v", saved, err)
	}
	f.want(http.StatusBadRequest, "PUT", path, "boss", map[string]any{"address": "203.0.113.5"})
	f.want(http.StatusOK, "PUT", path, "boss", map[string]any{"address": address})
	got, _ := f.want(http.StatusOK, "GET", path, "boss", nil)["vnc"].(map[string]any)
	if got["address"] != address || got["has_password"] != true || got["password"] != nil {
		t.Errorf("vnc = %v", got)
	}
	f.want(http.StatusNoContent, "DELETE", path, "boss", nil)
	if out := f.want(http.StatusOK, "GET", path, "boss", nil); out["vnc"] != nil {
		t.Errorf("after deleting: %v", out)
	}
}

func TestVMConsole(t *testing.T) {
	f, snapshots := newVMSnapshotHandler(t)
	screen, guest := net.Pipe()
	defer func() { _ = guest.Close() }()
	pve := proxmoxtest.New(t, map[int]*proxmoxtest.Guest{100: {Node: "pve", Type: "qemu", Name: "web"}})
	pve.VNC = func(string) (net.Conn, error) { return screen, nil }
	created := f.want(http.StatusCreated, "POST", "/hypervisors", "boss", map[string]any{
		"name": "Home", "kind": "proxmox", "url": pve.URL, "username": proxmoxtest.TokenID, "secret": proxmoxtest.Secret, "cert_fingerprint": pve.Fingerprint(),
	})
	host := f.host("ubuntu")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := NewVMConsoleHandler(f.d, store.NewAuditLogsStore(f.d), snapshots.enc, log)
	f.router.Post("/host-vms/{hostId}/console", h.Open)
	f.router.Get("/vm-console", h.ServeWS)
	srv := httptest.NewServer(f.router)
	defer srv.Close()
	dial := func(ticket any) (*websocket.Conn, error) {
		ws, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/vm-console?ticket="+ticket.(string), nil)
		if resp != nil {
			_ = resp.Body.Close()
		}
		return ws, err
	}
	open := "/host-vms/" + host + "/console"

	if out := f.want(http.StatusBadGateway, "POST", open, "boss", nil); !strings.HasPrefix(out["error"].(string), "No VM was found") {
		t.Errorf("without a VM: %v", out)
	}
	f.want(http.StatusOK, "PUT", "/host-vms/"+host, "boss", map[string]any{"hypervisor_id": created["id"], "ref": "100"})
	session := f.want(http.StatusOK, "POST", open, "boss", nil)
	if session["password"] != proxmoxtest.Password || session["source"] != "web (100)" {
		t.Errorf("session = %v", session)
	}
	ws, err := dial(session["ticket"])
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, []byte("RFB")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 3)
	if _, err := io.ReadFull(guest, got); err != nil || string(got) != "RFB" {
		t.Errorf("the VM got %q, %v", got, err)
	}
	if _, err := guest.Write([]byte("image")); err != nil {
		t.Fatal(err)
	}
	if kind, b, err := ws.ReadMessage(); err != nil || kind != websocket.BinaryMessage || string(b) != "image" {
		t.Errorf("message = %d, %q, %v", kind, b, err)
	}
	if _, err := dial(session["ticket"]); err == nil {
		t.Error("a ticket worked twice")
	}
	// The browser learns that the VM has gone.
	_ = guest.Close()
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := ws.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Errorf("after the end: %v", err)
	}
	_ = ws.Close()

	h.ttl = time.Millisecond
	session = f.want(http.StatusOK, "POST", open, "boss", nil)
	time.Sleep(50 * time.Millisecond)
	if _, err := dial(session["ticket"]); err == nil {
		t.Error("an expired ticket worked")
	}

	var good, bad int
	if err := f.d.RawQueryRow(t.Context(), `SELECT count(*) FILTER (WHERE success), count(*) FILTER (WHERE NOT success) FROM audit_logs WHERE event = 'vm_console_opened'`).Scan(&good, &bad); err != nil || good != 2 || bad != 1 {
		t.Errorf("audit = %d, %d, %v", good, bad, err)
	}
}
