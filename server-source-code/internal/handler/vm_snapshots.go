package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vmsnapshot"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	maxHypervisorName   = 100
	maxHypervisorField  = 500
	invalidSnapshotDays = "A snapshot can be kept for 1 to 30 days"
)

var (
	proxmoxTokenID  = regexp.MustCompile(`^[^@!\s=]+@[^@!\s=]+![^@!\s=]+$`)
	certFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validSnapshotDays(days *int32) bool {
	return days == nil || *days >= vmsnapshot.MinKeepDays && *days <= vmsnapshot.MaxKeepDays
}

// VMSnapshotsHandler manages the connections to hypervisors, which VM each host runs in, and
// the snapshots taken before patching.
type VMSnapshotsHandler struct {
	db          database.DBProvider
	permissions *store.PermissionsStore
	audit       *store.AuditLogsStore
	enc         *util.Encryption
	snapshots   *vmsnapshot.Service
	queue       *asynq.Client
	log         *slog.Logger
}

// NewVMSnapshotsHandler creates the handler.
func NewVMSnapshotsHandler(db database.DBProvider, permissions *store.PermissionsStore, audit *store.AuditLogsStore, enc *util.Encryption, queueClient *asynq.Client, log *slog.Logger) *VMSnapshotsHandler {
	return &VMSnapshotsHandler{db: db, permissions: permissions, audit: audit, enc: enc, snapshots: vmsnapshot.New(enc, log), queue: queueClient, log: log}
}

type hypervisorRequest struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Username string `json:"username"`
	// Secret may be empty on an update to keep the saved one.
	Secret          string `json:"secret"`
	CertFingerprint string `json:"cert_fingerprint"`
	// ClientID and ClientSecret are only for Contabo. ClientSecret may be empty like Secret.
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// validate cleans the request up and returns what is wrong with it, or "".
func (req *hypervisorRequest) validate() string {
	req.Name, req.Username, req.Secret = strings.TrimSpace(req.Name), strings.TrimSpace(req.Username), strings.TrimSpace(req.Secret)
	req.ClientID, req.ClientSecret = strings.TrimSpace(req.ClientID), strings.TrimSpace(req.ClientSecret)
	if req.Kind == hypervisor.KindContabo {
		// Contabo is always at the same address, and its certificate must be valid.
		req.URL, req.CertFingerprint = hypervisor.ContaboURL, ""
	} else {
		req.ClientID, req.ClientSecret = "", ""
	}
	switch {
	case req.Name == "" || utf8.RuneCountInString(req.Name) > maxHypervisorName:
		return "The name must have between 1 and 100 characters"
	case !slices.Contains([]string{hypervisor.KindProxmox, hypervisor.KindVSphere, hypervisor.KindContabo}, req.Kind):
		return "Choose Proxmox VE, VMware vSphere or Contabo"
	case req.Username == "" || len(req.Username) > maxHypervisorField || len(req.Secret) > maxHypervisorField:
		return "Enter the account"
	case req.Kind == hypervisor.KindContabo && req.ClientID == "" || len(req.ClientID) > maxHypervisorField || len(req.ClientSecret) > maxHypervisorField:
		return "Enter the client ID"
	case req.Kind == hypervisor.KindProxmox && !proxmoxTokenID.MatchString(req.Username):
		return "The token ID must look like user@pve!name"
	case req.CertFingerprint != "" && !certFingerprint.MatchString(req.CertFingerprint):
		return "Invalid certificate fingerprint"
	}
	url, err := hypervisor.NormalizeURL(req.Kind, req.URL)
	if err != nil {
		return "Invalid address: " + err.Error()
	}
	req.URL = url
	return ""
}

func (h *VMSnapshotsHandler) hypervisorResponse(r *http.Request, row db.Hypervisor, snapshots int32) map[string]any {
	out := map[string]any{"id": row.ID, "name": row.Name, "kind": row.Kind}
	if roleHas(r, h.permissions, func(p *models.RolePermission) bool { return p.CanManageSettings }) {
		out["url"], out["username"], out["cert_fingerprint"] = row.Url, row.Username, row.CertFingerprint
		out["client_id"] = row.ClientID
		out["last_checked_at"], out["last_error"], out["snapshot_count"] = pgTimeToISOPtr(row.LastCheckedAt), row.LastError, snapshots
	}
	return out
}

// ListHypervisors handles GET /patching/hypervisors.
func (h *VMSnapshotsHandler) ListHypervisors(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	rows, err := q.ListHypervisors(r.Context())
	if err != nil {
		h.fail(w, "list hypervisors", err)
		return
	}
	counts, err := q.CountExistingVMSnapshots(r.Context())
	if err != nil {
		h.fail(w, "count snapshots", err)
		return
	}
	byID := map[string]int32{}
	for _, c := range counts {
		byID[c.HypervisorID] = c.Count
	}
	out := make([]map[string]any, len(rows))
	for i, row := range rows {
		out[i] = h.hypervisorResponse(r, row, byID[row.ID])
	}
	JSON(w, http.StatusOK, map[string]any{"hypervisors": out})
}

// CreateHypervisor handles POST /patching/hypervisors.
func (h *VMSnapshotsHandler) CreateHypervisor(w http.ResponseWriter, r *http.Request) {
	req, ok := h.readHypervisor(w, r)
	if !ok {
		return
	}
	if req.Secret == "" || req.Kind == hypervisor.KindContabo && req.ClientSecret == "" {
		Error(w, http.StatusBadRequest, "Enter the secret or password")
		return
	}
	saved, ok := h.check(w, r, req)
	if !ok {
		return
	}
	row, err := h.db.DB(r.Context()).Queries.CreateHypervisor(r.Context(), db.CreateHypervisorParams{
		ID: uuid.New().String(), Name: req.Name, Kind: req.Kind, Url: req.URL, Username: req.Username, Secret: saved.Secret, CertFingerprint: req.CertFingerprint,
		ClientID: req.ClientID, ClientSecret: saved.ClientSecret,
	})
	if err != nil {
		h.fail(w, "create hypervisor", err)
		return
	}
	h.recordHypervisor(r, "hypervisor_created", row)
	JSON(w, http.StatusCreated, h.hypervisorResponse(r, row, 0))
}

// UpdateHypervisor handles PUT /patching/hypervisors/{id}.
func (h *VMSnapshotsHandler) UpdateHypervisor(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	old, err := q.GetHypervisor(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, "load hypervisor", err)
		return
	}
	req, ok := h.readHypervisor(w, r)
	if !ok {
		return
	}
	if req.Kind != old.Kind {
		Error(w, http.StatusBadRequest, "The type of a connection cannot be changed")
		return
	}
	for _, secret := range []struct {
		value *string
		saved string
	}{{&req.Secret, old.Secret}, {&req.ClientSecret, old.ClientSecret}} {
		if *secret.value != "" || secret.saved == "" {
			continue
		}
		// Otherwise the saved secret could be sent to a server of someone's choice.
		if req.URL != old.Url || req.Username != old.Username || req.ClientID != old.ClientID {
			Error(w, http.StatusBadRequest, "Enter the secret or password again when you change the address or the account")
			return
		}
		if h.enc != nil {
			*secret.value, err = h.enc.Decrypt(secret.saved)
		}
		if err != nil || *secret.value == "" {
			Error(w, http.StatusBadRequest, "The saved secret cannot be read any more. Enter it again")
			return
		}
	}
	saved, ok := h.check(w, r, req)
	if !ok {
		return
	}
	row, err := q.UpdateHypervisor(r.Context(), db.UpdateHypervisorParams{
		ID: old.ID, Name: req.Name, Url: req.URL, Username: req.Username, Secret: saved.Secret, CertFingerprint: req.CertFingerprint,
		ClientID: req.ClientID, ClientSecret: saved.ClientSecret,
	})
	if err != nil {
		h.fail(w, "update hypervisor", err)
		return
	}
	h.recordHypervisor(r, "hypervisor_updated", row)
	JSON(w, http.StatusOK, h.hypervisorResponse(r, row, 0))
}

// DeleteHypervisor handles DELETE /patching/hypervisors/{id}. Snapshots stay on the server.
func (h *VMSnapshotsHandler) DeleteHypervisor(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	row, err := q.GetHypervisor(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, "load hypervisor", err)
		return
	}
	if _, err := q.DeleteHypervisor(r.Context(), row.ID); err != nil {
		h.fail(w, "delete hypervisor", err)
		return
	}
	h.recordHypervisor(r, "hypervisor_deleted", row)
	w.WriteHeader(http.StatusNoContent)
}

func (h *VMSnapshotsHandler) readHypervisor(w http.ResponseWriter, r *http.Request) (req hypervisorRequest, ok bool) {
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

// check signs in to the server and returns it with encrypted secrets. When the certificate is not
// trusted it answers with its fingerprint, for the user to confirm.
func (h *VMSnapshotsHandler) check(w http.ResponseWriter, r *http.Request, req hypervisorRequest) (db.Hypervisor, bool) {
	row := db.Hypervisor{Kind: req.Kind, Url: req.URL, Username: req.Username, CertFingerprint: req.CertFingerprint, ClientID: req.ClientID}
	if h.enc == nil {
		Error(w, http.StatusServiceUnavailable, "The server has no key to encrypt the secret with")
		return row, false
	}
	var err error
	if row.Secret, err = h.enc.Encrypt(req.Secret); err == nil && req.ClientSecret != "" {
		row.ClientSecret, err = h.enc.Encrypt(req.ClientSecret)
	}
	if err != nil {
		h.fail(w, "encrypt secret", err)
		return row, false
	}
	client, err := h.snapshots.Connect(r.Context(), row)
	var vms []hypervisor.VM
	if err == nil {
		vms, err = client.ListVMs(r.Context())
		client.Close()
	}
	var cert *hypervisor.CertificateError
	switch {
	case req.Kind != hypervisor.KindContabo && errors.As(err, &cert):
		JSON(w, http.StatusConflict, map[string]any{
			"error":       "The certificate of the server is not trusted",
			"certificate": map[string]any{"fingerprint": cert.Fingerprint, "subject": cert.Subject, "not_after": cert.NotAfter.UTC().Format(time.RFC3339)},
		})
		return row, false
	case err != nil:
		Error(w, http.StatusBadGateway, "The connection does not work: "+err.Error())
		return row, false
	case len(vms) == 0:
		Error(w, http.StatusBadGateway, "The connection works, but the account sees no VMs. Check its permissions")
		return row, false
	}
	return row, true
}

// ListVMs handles GET /patching/vms, for choosing a VM by hand.
func (h *VMSnapshotsHandler) ListVMs(w http.ResponseWriter, r *http.Request) {
	d := h.db.DB(r.Context())
	rows, err := d.Queries.ListHypervisors(r.Context())
	if err != nil {
		h.fail(w, "list hypervisors", err)
		return
	}
	vms, problems := []map[string]string{}, []string{}
	for _, row := range rows {
		found, err := h.snapshots.ListVMs(r.Context(), d, row)
		if err != nil {
			problems = append(problems, row.Name+": "+err.Error())
		}
		for _, vm := range found {
			vms = append(vms, map[string]string{"hypervisor_id": row.ID, "hypervisor_name": row.Name, "ref": vm.Ref, "name": vm.Name})
		}
	}
	slices.SortStableFunc(vms, func(a, b map[string]string) int { return strings.Compare(a["name"], b["name"]) })
	JSON(w, http.StatusOK, map[string]any{"vms": vms, "problems": problems})
}

// ListHostVMs handles GET /patching/host-vms.
func (h *VMSnapshotsHandler) ListHostVMs(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.DB(r.Context()).Queries.ListHostsForVMMatch(r.Context())
	if err != nil {
		h.fail(w, "list host VMs", err)
		return
	}
	out := make([]map[string]any, len(rows))
	for i, row := range rows {
		out[i] = map[string]any{"host_id": row.ID, "host_name": row.FriendlyName, "vm": nil}
		if row.HypervisorID != nil {
			out[i]["vm"] = map[string]any{"hypervisor_id": row.HypervisorID, "ref": row.VmRef, "name": row.VmName, "manual": row.Manual}
		}
	}
	JSON(w, http.StatusOK, map[string]any{"hosts": out})
}

// MatchHostVMs handles POST /patching/host-vms/match.
func (h *VMSnapshotsHandler) MatchHostVMs(w http.ResponseWriter, r *http.Request) {
	problems, err := h.snapshots.Match(r.Context(), h.db.DB(r.Context()))
	if err != nil {
		h.fail(w, "match hosts", err)
		return
	}
	if problems == nil {
		problems = []string{}
	}
	JSON(w, http.StatusOK, map[string]any{"problems": problems})
}

// SetHostVM handles PUT /patching/host-vms/{hostId}.
func (h *VMSnapshotsHandler) SetHostVM(w http.ResponseWriter, r *http.Request) {
	var body struct {
		HypervisorID string `json:"hypervisor_id"`
		Ref          string `json:"ref"`
	}
	if err := decodeJSON(r, &body); err != nil || body.Ref == "" {
		Error(w, http.StatusBadRequest, "Choose a VM")
		return
	}
	d, hostID := h.db.DB(r.Context()), chi.URLParam(r, "hostId")
	row, err := d.Queries.GetHypervisor(r.Context(), body.HypervisorID)
	if err != nil {
		h.fail(w, "load hypervisor", err)
		return
	}
	client, err := h.snapshots.Connect(r.Context(), row)
	var vm hypervisor.VM
	if err == nil {
		vm, err = client.VM(r.Context(), body.Ref)
		client.Close()
	}
	if err != nil {
		Error(w, http.StatusBadGateway, "The VM could not be loaded: "+err.Error())
		return
	}
	err = d.Queries.SetHostVM(r.Context(), db.SetHostVMParams{HostID: hostID, HypervisorID: row.ID, VmRef: vm.Ref, VmName: vm.Name})
	if isForeignKeyViolation(err) {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	if err != nil {
		h.fail(w, "assign VM", err)
		return
	}
	h.record(r, "host_vm_assigned", map[string]any{"host_id": hostID, "hypervisor_id": row.ID, "vm_ref": vm.Ref, "vm_name": vm.Name})
	JSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ResetHostVM handles DELETE /patching/host-vms/{hostId}. The next search assigns a VM again.
func (h *VMSnapshotsHandler) ResetHostVM(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	n, err := h.db.DB(r.Context()).Queries.DeleteHostVM(r.Context(), hostID)
	if err != nil {
		h.fail(w, "reset VM", err)
		return
	}
	if n > 0 {
		h.record(r, "host_vm_reset", map[string]any{"host_id": truncateForLog(hostID, 64)})
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListSnapshots handles GET /patching/snapshots.
func (h *VMSnapshotsHandler) ListSnapshots(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.DB(r.Context()).Queries.ListExistingVMSnapshots(r.Context())
	if err != nil {
		h.fail(w, "list snapshots", err)
		return
	}
	out := make([]map[string]any, len(rows))
	for i, s := range rows {
		out[i] = map[string]any{
			"id": s.ID, "patch_run_id": s.PatchRunID, "host_id": s.HostID, "host_name": s.HostName, "vm_name": s.VmName, "name": s.Name,
			"status": s.Status, "error_message": s.ErrorMessage, "hypervisor_name": s.HypervisorName,
			"created_at": pgTimeToISOPtr(s.CreatedAt), "delete_after": pgTimeToISOPtr(s.DeleteAfter),
		}
	}
	JSON(w, http.StatusOK, map[string]any{"snapshots": out})
}

// ListHostSnapshots handles GET /patching/host-vms/{hostId}/snapshots.
func (h *VMSnapshotsHandler) ListHostSnapshots(w http.ResponseWriter, r *http.Request) {
	d, hostID := h.db.DB(r.Context()), chi.URLParam(r, "hostId")
	found, err := h.snapshots.ForHost(r.Context(), d, hostID)
	if err != nil {
		h.fail(w, "list snapshots of a host", err)
		return
	}
	rollback, err := h.snapshots.LatestRollback(r.Context(), d, hostID)
	if err != nil {
		h.fail(w, "load rollback of a host", err)
		return
	}
	list := make([]map[string]any, len(found.Snapshots))
	for i, s := range found.Snapshots {
		one := map[string]any{
			"id": s.ID, "name": s.Name, "description": s.Description, "hypervisor_name": s.Hypervisor, "listed": s.Listed,
			"created_at": timeToISOPtr(s.CreatedAt), "expires_at": timeToISOPtr(s.ExpiresAt), "own": nil,
		}
		if o := s.Own; o != nil {
			one["own"] = map[string]any{"id": o.ID, "patch_run_id": o.PatchRunID, "status": o.Status, "error_message": o.ErrorMessage, "delete_after": pgTimeToISOPtr(o.DeleteAfter)}
		}
		list[i] = one
	}
	out := map[string]any{"vm": nil, "snapshots": list, "problem": found.Problem, "rollback": rollbackResponse(rollback)}
	if found.VM != nil {
		out["vm"] = map[string]any{"name": found.VM.VmName, "ref": found.VM.VmRef, "manual": found.VM.Manual, "hypervisor_name": found.Hypervisor, "hypervisor_kind": found.HypervisorKind}
	}
	JSON(w, http.StatusOK, out)
}

func rollbackResponse(rb *db.VmRollback) map[string]any {
	if rb == nil {
		return nil
	}
	return map[string]any{
		"id": rb.ID, "vm_name": rb.VmName, "snapshot_name": rb.SnapshotName, "start": rb.StartVm, "status": rb.Status, "message": rb.Message,
		"created_at": pgTimeToISOPtr(rb.CreatedAt), "completed_at": pgTimeToISOPtr(rb.CompletedAt),
	}
}

// RollBackHost handles POST /patching/host-vms/{hostId}/rollback. The queue carries it out.
func (h *VMSnapshotsHandler) RollBackHost(w http.ResponseWriter, r *http.Request) {
	// It throws data away and undoes patches, so it takes the permission for both.
	if !roleHas(r, h.permissions, func(p *models.RolePermission) bool { return p.CanManageHosts && p.CanManagePatching }) {
		Error(w, http.StatusForbidden, "You need the permissions to manage hosts and to manage patching")
		return
	}
	var body struct {
		SnapshotID string `json:"snapshot_id"`
		Start      *bool  `json:"start"`
	}
	if err := decodeJSON(r, &body); err != nil || body.SnapshotID == "" || body.Start == nil {
		Error(w, http.StatusBadRequest, "Choose a snapshot")
		return
	}
	hostID := chi.URLParam(r, "hostId")
	userID, _ := r.Context().Value(middleware.UserIDKey).(string)
	rb, err := h.snapshots.RequestRollback(r.Context(), h.db.DB(r.Context()), hostID, body.SnapshotID, *body.Start, userID)
	var unavailable *vmsnapshot.UnavailableError
	switch {
	case errors.Is(err, vmsnapshot.ErrRollbackActive):
		Error(w, http.StatusConflict, "A rollback of this host is already in progress")
		return
	case errors.Is(err, vmsnapshot.ErrSnapshotBeingDeleted):
		Error(w, http.StatusConflict, "This snapshot is being deleted")
		return
	case errors.As(err, &unavailable):
		Error(w, http.StatusBadGateway, "The VM cannot be rolled back: "+unavailable.Error())
		return
	case err != nil:
		h.fail(w, "request rollback", err)
		return
	}
	h.record(r, "vm_rollback_requested", map[string]any{
		"host_id": hostID, "rollback_id": rb.ID, "vm_ref": rb.VmRef, "vm_name": rb.VmName, "snapshot_name": rb.SnapshotName, "start": rb.StartVm,
	})
	if h.queue != nil {
		task, err := queue.NewVMRollbackTask(queue.VMRollbackPayload{RollbackID: rb.ID, Host: hostctx.TenantHostKey(r.Context())})
		if err == nil {
			_, err = h.queue.EnqueueContext(r.Context(), task)
		}
		if err != nil {
			// The pass over the snapshots picks it up within a minute.
			h.log.Warn("vm snapshots: queue rollback", "rollback_id", rb.ID, "error", err)
		}
	}
	JSON(w, http.StatusAccepted, map[string]any{"rollback": rollbackResponse(&rb)})
}

// DeleteSnapshot handles DELETE /patching/snapshots/{id}. The queue deletes it within a minute.
func (h *VMSnapshotsHandler) DeleteSnapshot(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	s, err := q.GetVMSnapshot(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, "load snapshot", err)
		return
	}
	n, err := q.ExpireVMSnapshot(r.Context(), s.ID)
	if err != nil {
		h.fail(w, "delete snapshot", err)
		return
	}
	if n == 0 {
		Error(w, http.StatusConflict, "This snapshot cannot be deleted now")
		return
	}
	h.record(r, "vm_snapshot_deleted", map[string]any{"snapshot_id": s.ID, "name": s.Name, "vm_name": s.VmName, "host_id": s.HostID})
	JSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func timeToISOPtr(t time.Time) *string {
	return pgTimeToISOPtr(pgtype.Timestamp{Time: t, Valid: !t.IsZero()})
}

func (h *VMSnapshotsHandler) fail(w http.ResponseWriter, action string, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		Error(w, http.StatusNotFound, "Not found")
		return
	}
	h.log.Error("vm snapshots: "+action, "error", err)
	Error(w, http.StatusInternalServerError, "The request could not be processed")
}

func (h *VMSnapshotsHandler) recordHypervisor(r *http.Request, event string, row db.Hypervisor) {
	h.record(r, event, map[string]any{"hypervisor_id": row.ID, "name": row.Name, "kind": row.Kind, "url": row.Url, "username": row.Username, "cert_fingerprint": row.CertFingerprint})
}

func (h *VMSnapshotsHandler) record(r *http.Request, event string, meta map[string]any) {
	actor, _ := r.Context().Value(middleware.UserIDKey).(string)
	if err := h.audit.Record(r.Context(), newAuditEntry(r, event, actor, "", true, meta)); err != nil {
		h.log.Error("vm snapshots: audit", "event", event, "error", err)
	}
}

// patchRunSnapshotResponse describes the snapshot of a run, or nil when none was asked for.
func patchRunSnapshotResponse(run *db.GetPatchRunByIDRow, s *db.VmSnapshot) map[string]any {
	if run.SnapshotKeepDays == nil {
		return nil
	}
	out := map[string]any{"status": "pending", "keep_days": run.SnapshotKeepDays, "required": run.SnapshotRequired}
	if s != nil {
		out["status"], out["name"], out["vm_name"], out["error_message"] = s.Status, s.Name, s.VmName, s.ErrorMessage
		out["created_at"], out["delete_after"], out["deleted_at"] = pgTimeToISOPtr(s.CreatedAt), pgTimeToISOPtr(s.DeleteAfter), pgTimeToISOPtr(s.DeletedAt)
	}
	return out
}
