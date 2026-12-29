package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtgpause"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	maxPRTGField     = 500
	maxDevicesOfHost = 50
	recentPRTGPauses = 50
)

// PRTGHandler manages the connections to PRTG and which devices belong to each host.
type PRTGHandler struct {
	db          database.DBProvider
	permissions *store.PermissionsStore
	audit       *store.AuditLogsStore
	enc         *util.Encryption
	prtg        *prtgpause.Service
	log         *slog.Logger
}

// NewPRTGHandler creates the handler.
func NewPRTGHandler(db database.DBProvider, permissions *store.PermissionsStore, audit *store.AuditLogsStore, enc *util.Encryption, prtg *prtgpause.Service, log *slog.Logger) *PRTGHandler {
	return &PRTGHandler{db: db, permissions: permissions, audit: audit, enc: enc, prtg: prtg, log: log}
}

type prtgServerRequest struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// APIKey may be empty on an update to keep the saved one.
	APIKey          string `json:"api_key"`
	CertFingerprint string `json:"cert_fingerprint"`
	MaxPauseMinutes int32  `json:"max_pause_minutes"`
}

// validate cleans the request up and returns what is wrong with it, or "".
func (req *prtgServerRequest) validate() string {
	req.Name, req.APIKey = strings.TrimSpace(req.Name), strings.TrimSpace(req.APIKey)
	if req.MaxPauseMinutes == 0 {
		req.MaxPauseMinutes = prtgpause.DefaultPauseMinutes
	}
	switch {
	case req.Name == "" || utf8.RuneCountInString(req.Name) > maxHypervisorName:
		return "The name must have between 1 and 100 characters"
	case len(req.APIKey) > maxPRTGField:
		return "The API key is too long"
	case req.CertFingerprint != "" && !certFingerprint.MatchString(req.CertFingerprint):
		return "Invalid certificate fingerprint"
	case req.MaxPauseMinutes < prtgpause.MinPauseMinutes || req.MaxPauseMinutes > prtgpause.MaxPauseMinutes:
		return "The longest pause must be between 1 and 24 hours"
	}
	url, err := hypervisor.NormalizeURL("", req.URL)
	if err != nil {
		return "Invalid address: " + err.Error()
	}
	req.URL = url
	return ""
}

func (h *PRTGHandler) serverResponse(r *http.Request, row db.PrtgServer) map[string]any {
	out := map[string]any{"id": row.ID, "name": row.Name, "max_pause_minutes": row.MaxPauseMinutes}
	if roleHas(r, h.permissions, func(p *models.RolePermission) bool { return p.CanManageSettings }) {
		out["url"], out["cert_fingerprint"] = row.Url, row.CertFingerprint
	}
	return out
}

// ListServers handles GET /patching/prtg/servers.
func (h *PRTGHandler) ListServers(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.DB(r.Context()).Queries.ListPRTGServers(r.Context())
	if err != nil {
		h.fail(w, "list servers", err)
		return
	}
	out := make([]map[string]any, len(rows))
	for i, row := range rows {
		out[i] = h.serverResponse(r, row)
	}
	JSON(w, http.StatusOK, map[string]any{"servers": out})
}

// CreateServer handles POST /patching/prtg/servers.
func (h *PRTGHandler) CreateServer(w http.ResponseWriter, r *http.Request) {
	req, ok := h.readServer(w, r)
	if !ok {
		return
	}
	if req.APIKey == "" {
		Error(w, http.StatusBadRequest, "Enter the API key")
		return
	}
	key, ok := h.check(w, r, req)
	if !ok {
		return
	}
	row, err := h.db.DB(r.Context()).Queries.CreatePRTGServer(r.Context(), db.CreatePRTGServerParams{
		ID: uuid.New().String(), Name: req.Name, Url: req.URL, ApiKey: key, CertFingerprint: req.CertFingerprint, MaxPauseMinutes: req.MaxPauseMinutes,
	})
	if err != nil {
		h.fail(w, "create server", err)
		return
	}
	h.recordServer(r, "prtg_server_created", row)
	JSON(w, http.StatusCreated, h.serverResponse(r, row))
}

// UpdateServer handles PUT /patching/prtg/servers/{id}.
func (h *PRTGHandler) UpdateServer(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	old, err := q.GetPRTGServer(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, "load server", err)
		return
	}
	req, ok := h.readServer(w, r)
	if !ok {
		return
	}
	if req.APIKey == "" {
		// Otherwise the saved key could be sent to a server of someone's choice.
		if req.URL != old.Url {
			Error(w, http.StatusBadRequest, "Enter the API key again when you change the address")
			return
		}
		if h.enc != nil {
			req.APIKey, err = h.enc.Decrypt(old.ApiKey)
		}
		if err != nil || req.APIKey == "" {
			Error(w, http.StatusBadRequest, "The saved API key cannot be read any more. Enter it again")
			return
		}
	}
	key, ok := h.check(w, r, req)
	if !ok {
		return
	}
	row, err := q.UpdatePRTGServer(r.Context(), db.UpdatePRTGServerParams{
		ID: old.ID, Name: req.Name, Url: req.URL, ApiKey: key, CertFingerprint: req.CertFingerprint, MaxPauseMinutes: req.MaxPauseMinutes,
	})
	if err != nil {
		h.fail(w, "update server", err)
		return
	}
	h.recordServer(r, "prtg_server_updated", row)
	JSON(w, http.StatusOK, h.serverResponse(r, row))
}

// DeleteServer handles DELETE /patching/prtg/servers/{id}.
func (h *PRTGHandler) DeleteServer(w http.ResponseWriter, r *http.Request) {
	d := h.db.DB(r.Context())
	row, err := d.Queries.GetPRTGServer(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, "load server", err)
		return
	}
	if err := h.prtg.Release(r.Context(), d, row); err != nil {
		h.fail(w, "resume devices", err)
		return
	}
	if _, err := d.Queries.DeletePRTGServer(r.Context(), row.ID); err != nil {
		h.fail(w, "delete server", err)
		return
	}
	h.recordServer(r, "prtg_server_deleted", row)
	w.WriteHeader(http.StatusNoContent)
}

func (h *PRTGHandler) readServer(w http.ResponseWriter, r *http.Request) (req prtgServerRequest, ok bool) {
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return req, false
	}
	if msg := req.validate(); msg != "" {
		Error(w, http.StatusBadRequest, msg)
		return req, false
	}
	return req, true
}

// check signs in to the server and returns the encrypted API key. When the certificate is not
// trusted it answers with its fingerprint, for the user to confirm.
func (h *PRTGHandler) check(w http.ResponseWriter, r *http.Request, req prtgServerRequest) (string, bool) {
	if h.enc == nil {
		Error(w, http.StatusServiceUnavailable, "The server has no key to encrypt the API key with")
		return "", false
	}
	key, err := h.enc.Encrypt(req.APIKey)
	if err != nil {
		h.fail(w, "encrypt API key", err)
		return "", false
	}
	visible, err := h.prtg.Check(r.Context(), db.PrtgServer{Url: req.URL, ApiKey: key, CertFingerprint: req.CertFingerprint})
	var cert *hypervisor.CertificateError
	switch {
	case errors.As(err, &cert):
		JSON(w, http.StatusConflict, map[string]any{
			"error":       "The certificate of the server is not trusted",
			"certificate": map[string]any{"fingerprint": cert.Fingerprint, "subject": cert.Subject, "not_after": cert.NotAfter.UTC().Format(time.RFC3339)},
		})
		return "", false
	case err != nil:
		Error(w, http.StatusBadGateway, "The connection does not work: "+err.Error())
		return "", false
	case !visible:
		Error(w, http.StatusBadGateway, "The connection works, but the API key does not see any devices. Check its access rights in PRTG")
		return "", false
	}
	return key, true
}

// prtgProblems describes what went wrong. loading is set while a server still sends its devices.
func prtgProblems(problems []prtgpause.Problem) (out []string, loading bool) {
	out = []string{}
	for _, p := range problems {
		if errors.Is(p.Err, prtgpause.ErrLoading) {
			loading = true
			continue
		}
		message := p.Server.Name + ": " + p.Err.Error()
		if p.Outdated {
			message += ". The devices shown are from an earlier answer"
		}
		out = append(out, message)
	}
	return out, loading
}

// ListDevices handles GET /patching/prtg/devices.
func (h *PRTGHandler) ListDevices(w http.ResponseWriter, r *http.Request) {
	all, problems, err := h.prtg.AllDevices(r.Context(), h.db.DB(r.Context()))
	if err != nil {
		h.fail(w, "list devices", err)
		return
	}
	out := []map[string]any{}
	for serverID, devices := range all {
		for _, d := range devices {
			out = append(out, map[string]any{"server_id": serverID, "id": d.ID, "name": d.Name, "address": d.Address, "group": d.Group})
		}
	}
	messages, loading := prtgProblems(problems)
	JSON(w, http.StatusOK, map[string]any{"devices": out, "problems": messages, "loading": loading})
}

// ListHosts handles GET /patching/prtg/hosts. With refresh=true it asks PRTG again.
func (h *PRTGHandler) ListHosts(w http.ResponseWriter, r *http.Request) {
	hosts, problems, err := h.prtg.Hosts(r.Context(), h.db.DB(r.Context()), r.URL.Query().Get("refresh") == "true")
	if err != nil {
		h.fail(w, "list hosts", err)
		return
	}
	out := make([]map[string]any, len(hosts))
	for i, host := range hosts {
		mode := "auto"
		if host.Excluded {
			mode = "never"
		} else if host.Manual {
			mode = "devices"
		}
		devices := make([]map[string]any, len(host.Devices))
		for j, d := range host.Devices {
			devices[j] = map[string]any{"server_id": d.ServerID, "id": d.ID, "name": d.Name, "address": d.Address, "missing": d.Missing}
		}
		out[i] = map[string]any{"host_id": host.ID, "host_name": host.FriendlyName, "mode": mode, "devices": devices}
	}
	messages, loading := prtgProblems(problems)
	JSON(w, http.StatusOK, map[string]any{"hosts": out, "problems": messages, "loading": loading})
}

// SetHost handles PUT /patching/prtg/hosts/{hostId}.
func (h *PRTGHandler) SetHost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode    string `json:"mode"`
		Devices []struct {
			ServerID string `json:"server_id"`
			ID       int64  `json:"id"`
		} `json:"devices"`
	}
	if err := decodeJSON(r, &body); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	d, hostID := h.db.DB(r.Context()), chi.URLParam(r, "hostId")
	var chosen []db.AddPRTGHostDeviceParams
	switch body.Mode {
	case "auto", "never":
	case "devices":
		if len(body.Devices) == 0 || len(body.Devices) > maxDevicesOfHost {
			Error(w, http.StatusBadRequest, "Choose between 1 and 50 devices")
			return
		}
		all, problems, err := h.prtg.AllDevices(r.Context(), d)
		if err != nil {
			h.fail(w, "list devices", err)
			return
		}
		for _, want := range body.Devices {
			name := ""
			for _, device := range all[want.ServerID] {
				if device.ID == want.ID {
					name = device.Name
				}
			}
			if name == "" {
				message := "A chosen device was not found in PRTG"
				for _, p := range problems {
					message += ". " + p.Server.Name + ": " + p.Err.Error()
				}
				Error(w, http.StatusBadGateway, message)
				return
			}
			chosen = append(chosen, db.AddPRTGHostDeviceParams{HostID: hostID, ServerID: want.ServerID, DeviceID: want.ID, DeviceName: name})
		}
	default:
		Error(w, http.StatusBadRequest, "Choose how the devices of the host are found")
		return
	}
	err := h.saveHost(r, d, hostID, body.Mode == "never", chosen)
	if isForeignKeyViolation(err) {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	if err != nil {
		h.fail(w, "save host", err)
		return
	}
	h.record(r, "prtg_host_changed", map[string]any{"host_id": truncateForLog(hostID, 64), "mode": body.Mode, "devices": len(chosen)})
	JSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *PRTGHandler) saveHost(r *http.Request, d *database.DB, hostID string, never bool, chosen []db.AddPRTGHostDeviceParams) error {
	tx, err := d.Begin(r.Context())
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	q := d.Queries.WithTx(tx)
	if err := q.ClearPRTGHostDevices(r.Context(), hostID); err != nil {
		return err
	}
	if never {
		err = q.ExcludePRTGHost(r.Context(), hostID)
	} else {
		err = q.IncludePRTGHost(r.Context(), hostID)
	}
	if err != nil {
		return err
	}
	for _, c := range chosen {
		if err := q.AddPRTGHostDevice(r.Context(), c); err != nil {
			return err
		}
	}
	return tx.Commit(r.Context())
}

// ListPauses handles GET /patching/prtg/pauses.
func (h *PRTGHandler) ListPauses(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.DB(r.Context()).Queries.ListRecentPRTGPauses(r.Context(), recentPRTGPauses)
	if err != nil {
		h.fail(w, "list pauses", err)
		return
	}
	out := make([]map[string]any, len(rows))
	for i, p := range rows {
		out[i] = map[string]any{
			"id": p.ID, "server_name": p.ServerName, "device_name": p.DeviceName, "host_name": p.HostName, "patch_run_id": p.PatchRunID,
			"restart": p.RestartAt.Valid, "status": p.Status, "error_message": p.ErrorMessage,
			"created_at": pgTimeToISOPtr(p.CreatedAt), "paused_until": pgTimeToISOPtr(p.PausedUntil), "resumed_at": pgTimeToISOPtr(p.ResumedAt),
		}
	}
	JSON(w, http.StatusOK, map[string]any{"pauses": out})
}

func (h *PRTGHandler) fail(w http.ResponseWriter, action string, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		Error(w, http.StatusNotFound, "Not found")
		return
	}
	h.log.Error("prtg: "+action, "error", err)
	Error(w, http.StatusInternalServerError, "The request could not be processed")
}

func (h *PRTGHandler) recordServer(r *http.Request, event string, row db.PrtgServer) {
	h.record(r, event, map[string]any{"server_id": row.ID, "name": row.Name, "url": row.Url, "cert_fingerprint": row.CertFingerprint, "max_pause_minutes": row.MaxPauseMinutes})
}

func (h *PRTGHandler) record(r *http.Request, event string, meta map[string]any) {
	actor, _ := r.Context().Value(middleware.UserIDKey).(string)
	if err := h.audit.Record(r.Context(), newAuditEntry(r, event, actor, "", true, meta)); err != nil {
		h.log.Error("prtg: audit", "event", event, "error", err)
	}
}

func patchRunPRTGResponse(pauses []db.PrtgPause) []map[string]any {
	out := make([]map[string]any, len(pauses))
	for i, p := range pauses {
		out[i] = map[string]any{
			"id": p.ID, "device_name": p.DeviceName, "status": p.Status, "error_message": p.ErrorMessage,
			"created_at": pgTimeToISOPtr(p.CreatedAt), "resumed_at": pgTimeToISOPtr(p.ResumedAt),
		}
	}
	return out
}
