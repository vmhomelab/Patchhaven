package handler

import (
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vmsnapshot"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vnc"
	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5"
)

const (
	vmConsoleTicketTTL = 30 * time.Second
	// Keys, mouse movements and pasted text are small.
	vmConsoleReadLimit = 1 << 20
	maxVNCPassword     = 200
)

// VMConsoleHandler manages the VNC servers of hosts and shows the screen of the VM a host runs in. Open connects to the hypervisor,
// so that problems have a readable answer, and ServeWS then hands that connection to the browser.
type VMConsoleHandler struct {
	db       database.DBProvider
	audit    *store.AuditLogsStore
	vms      *vmsnapshot.Service
	enc      *util.Encryption
	log      *slog.Logger
	upgrader websocket.Upgrader
	ttl      time.Duration

	mu      sync.Mutex
	waiting map[string]*vmsnapshot.Console // by ticket
}

// NewVMConsoleHandler creates the handler.
func NewVMConsoleHandler(db database.DBProvider, audit *store.AuditLogsStore, enc *util.Encryption, log *slog.Logger) *VMConsoleHandler {
	return &VMConsoleHandler{
		db: db, audit: audit, vms: vmsnapshot.New(enc, log), enc: enc, log: log, ttl: vmConsoleTicketTTL, waiting: map[string]*vmsnapshot.Console{},
		// The ticket authenticates the request, not a cookie.
		upgrader: websocket.Upgrader{Subprotocols: []string{"binary"}, CheckOrigin: func(*http.Request) bool { return true }},
	}
}

// GetVNC handles GET /hosts/{hostId}/vnc.
func (h *VMConsoleHandler) GetVNC(w http.ResponseWriter, r *http.Request) {
	row, err := h.db.DB(r.Context()).Queries.GetHostVNC(r.Context(), chi.URLParam(r, "hostId"))
	if errors.Is(err, pgx.ErrNoRows) {
		JSON(w, http.StatusOK, map[string]any{"vnc": nil})
		return
	}
	if err != nil {
		h.fail(w, "load VNC server", err)
		return
	}
	JSON(w, http.StatusOK, map[string]any{"vnc": map[string]any{"address": row.Address, "has_password": row.Password != ""}})
}

// SetVNC handles PUT /hosts/{hostId}/vnc. Without a password the saved one stays, or the user
// is asked for it when connecting.
func (h *VMConsoleHandler) SetVNC(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address  string `json:"address"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	address, err := vnc.NormalizeAddress(body.Address)
	if err != nil {
		Error(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(body.Password) > maxVNCPassword {
		Error(w, http.StatusBadRequest, "The password is too long")
		return
	}
	q, hostID := h.db.DB(r.Context()).Queries, chi.URLParam(r, "hostId")
	password := ""
	if body.Password != "" {
		if h.enc == nil {
			Error(w, http.StatusServiceUnavailable, "The server has no key to encrypt the password with")
			return
		}
		if password, err = h.enc.Encrypt(body.Password); err != nil {
			h.fail(w, "encrypt password", err)
			return
		}
	} else {
		old, err := q.GetHostVNC(r.Context(), hostID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			h.fail(w, "load VNC server", err)
			return
		}
		if old.Password != "" && old.Address != address {
			// Otherwise the saved password could be used at a server of someone's choice.
			Error(w, http.StatusBadRequest, "Enter the password again when you change the address, or remove the settings first")
			return
		}
		password = old.Password
	}
	err = q.SetHostVNC(r.Context(), db.SetHostVNCParams{HostID: hostID, Address: address, Password: password})
	if isForeignKeyViolation(err) {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	if err != nil {
		h.fail(w, "save VNC server", err)
		return
	}
	h.record(r, "host_vnc_saved", true, hostID, map[string]any{"address": address, "has_password": password != ""})
	JSON(w, http.StatusOK, map[string]any{"vnc": map[string]any{"address": address, "has_password": password != ""}})
}

// DeleteVNC handles DELETE /hosts/{hostId}/vnc.
func (h *VMConsoleHandler) DeleteVNC(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	n, err := h.db.DB(r.Context()).Queries.DeleteHostVNC(r.Context(), hostID)
	if err != nil {
		h.fail(w, "delete VNC server", err)
		return
	}
	if n > 0 {
		h.record(r, "host_vnc_deleted", true, hostID, map[string]any{})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *VMConsoleHandler) fail(w http.ResponseWriter, action string, err error) {
	h.log.Error("vm console: "+action, "error", err)
	Error(w, http.StatusInternalServerError, "The request could not be processed")
}

func (h *VMConsoleHandler) record(r *http.Request, event string, success bool, hostID string, meta map[string]any) {
	actor, _ := r.Context().Value(middleware.UserIDKey).(string)
	meta["host_id"] = truncateForLog(hostID, 64)
	if err := h.audit.Record(r.Context(), newAuditEntry(r, event, actor, "", success, meta)); err != nil {
		h.log.Error("vm console: audit", "event", event, "error", err)
	}
}

// Open handles POST /patching/host-vms/{hostId}/console.
func (h *VMConsoleHandler) Open(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	console, err := h.vms.OpenConsole(r.Context(), h.db.DB(r.Context()), hostID)
	if err != nil {
		h.log.Warn("vm console: not opened", "host_id", truncateForLog(hostID, 64), "error", err)
		h.record(r, "vm_console_opened", false, hostID, map[string]any{"error": err.Error()})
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
	h.record(r, "vm_console_opened", true, hostID, map[string]any{"source": console.Source, "hypervisor_id": console.HypervisorID})
	JSON(w, http.StatusOK, map[string]any{"ticket": ticket, "password": console.Password, "source": console.Source})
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
	stream := vnc.OverWebSocket(browser)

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
		_, _ = io.Copy(stream, console.Conn)
		_ = browser.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(sshTerminalWriteWait))
		_ = browser.Close()
	}()
	_, _ = io.Copy(console.Conn, stream)
	_ = console.Conn.Close()
	_ = browser.Close()
	<-done
}
