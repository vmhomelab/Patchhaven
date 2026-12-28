package handler

import (
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vmsnapshot"
	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
)

const (
	vmConsoleTicketTTL = 30 * time.Second
	// Keys, mouse movements and pasted text are small.
	vmConsoleReadLimit = 1 << 20
)

// VMConsoleHandler shows the screen of the VM a host runs in. Open connects to the hypervisor,
// so that problems have a readable answer, and ServeWS then hands that connection to the browser.
type VMConsoleHandler struct {
	db       database.DBProvider
	audit    *store.AuditLogsStore
	vms      *vmsnapshot.Service
	log      *slog.Logger
	upgrader websocket.Upgrader
	ttl      time.Duration

	mu      sync.Mutex
	waiting map[string]*vmsnapshot.Console // by ticket
}

// NewVMConsoleHandler creates the handler.
func NewVMConsoleHandler(db database.DBProvider, audit *store.AuditLogsStore, enc *util.Encryption, log *slog.Logger) *VMConsoleHandler {
	return &VMConsoleHandler{
		db: db, audit: audit, vms: vmsnapshot.New(enc, log), log: log, ttl: vmConsoleTicketTTL, waiting: map[string]*vmsnapshot.Console{},
		// The ticket authenticates the request, not a cookie.
		upgrader: websocket.Upgrader{Subprotocols: []string{"binary"}, CheckOrigin: func(*http.Request) bool { return true }},
	}
}

// Open handles POST /patching/host-vms/{hostId}/console.
func (h *VMConsoleHandler) Open(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	actor, _ := r.Context().Value(middleware.UserIDKey).(string)
	record := func(success bool, meta map[string]any) {
		meta["host_id"] = truncateForLog(hostID, 64)
		if err := h.audit.Record(r.Context(), newAuditEntry(r, "vm_console_opened", actor, "", success, meta)); err != nil {
			h.log.Error("vm console: audit", "error", err)
		}
	}
	console, err := h.vms.OpenConsole(r.Context(), h.db.DB(r.Context()), hostID)
	if err != nil {
		h.log.Warn("vm console: not opened", "host_id", truncateForLog(hostID, 64), "error", err)
		record(false, map[string]any{"error": err.Error()})
		Error(w, http.StatusBadGateway, err.Error())
		return
	}
	ticket := rand.Text()
	h.mu.Lock()
	h.waiting[ticket] = console
	h.mu.Unlock()
	time.AfterFunc(h.ttl, func() {
		if c := h.take(ticket); c != nil {
			c.Close()
		}
	})
	record(true, map[string]any{"hypervisor_id": console.HypervisorID, "vm_ref": console.VM.Ref, "vm_name": console.VM.Name})
	JSON(w, http.StatusOK, map[string]any{
		"ticket": ticket, "password": console.Password, "vm": map[string]string{"name": console.VM.Name, "ref": console.VM.Ref},
	})
}

func (h *VMConsoleHandler) take(ticket string) *vmsnapshot.Console {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.waiting[ticket]
	delete(h.waiting, ticket)
	return c
}

// ServeWS handles GET /vm-console?ticket=... and carries the VNC protocol.
func (h *VMConsoleHandler) ServeWS(w http.ResponseWriter, r *http.Request) {
	console := h.take(r.URL.Query().Get("ticket"))
	if console == nil {
		Error(w, http.StatusUnauthorized, "Invalid or expired ticket")
		return
	}
	defer console.Close()
	browser, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		h.log.Warn("vm console: upgrade failed", "error", err)
		return
	}
	defer func() { _ = browser.Close() }()

	// Browsers answer pings by themselves, so only one that is gone runs into the deadline.
	alive := func(string) error { return browser.SetReadDeadline(time.Now().Add(sshTerminalPongWait)) }
	_ = alive("")
	browser.SetPongHandler(alive)
	browser.SetReadLimit(vmConsoleReadLimit)
	stop := make(chan struct{})
	defer close(stop)
	go runTerminalPings(browser, sshTerminalPingPeriod, stop)

	// Closing both connections ends the direction that is still open.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = relayBinary(browser, console.Conn)
		_ = browser.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(sshTerminalWriteWait))
		_ = browser.Close()
	}()
	_ = relayBinary(console.Conn, browser)
	_ = console.Conn.Close()
	_ = browser.Close()
	<-done
}

// relayBinary passes messages on until one of the connections ends.
func relayBinary(to, from *websocket.Conn) error {
	for {
		_, message, err := from.NextReader()
		if err != nil {
			return err
		}
		out, err := to.NextWriter(websocket.BinaryMessage)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, message); err != nil {
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
}
