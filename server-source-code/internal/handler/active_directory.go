package handler

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/activedirectory"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/netguard"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	maxADField = 500
	// inactiveAfter is how long a computer may not have signed in and still count as in use.
	// The domain knows the time only to about 14 days.
	inactiveAfter = 90 * 24 * time.Hour
)

// ActiveDirectoryHandler compares the hosts with the computer accounts of a domain.
type ActiveDirectoryHandler struct {
	db          database.DBProvider
	permissions *store.PermissionsStore
	audit       *store.AuditLogsStore
	enc         *util.Encryption
	service     *activedirectory.Service
	read        func(context.Context, activedirectory.Server) (*activedirectory.Domain, error)
	log         *slog.Logger
}

// NewActiveDirectoryHandler creates the handler.
func NewActiveDirectoryHandler(db database.DBProvider, permissions *store.PermissionsStore, audit *store.AuditLogsStore, enc *util.Encryption, service *activedirectory.Service, log *slog.Logger) *ActiveDirectoryHandler {
	return &ActiveDirectoryHandler{db: db, permissions: permissions, audit: audit, enc: enc, service: service, read: activedirectory.Read, log: log}
}

type adConnectionRequest struct {
	Host            string `json:"host"`
	Port            int32  `json:"port"`
	CertFingerprint string `json:"cert_fingerprint"`
	Username        string `json:"username"`
	// Password may be empty to keep the saved one.
	Password string `json:"password"`
	BaseDN   string `json:"base_dn"`
}

// validate cleans the request up and returns what is wrong with it, or "".
func (req *adConnectionRequest) validate() string {
	req.Host, req.Username, req.BaseDN = strings.TrimSpace(req.Host), strings.TrimSpace(req.Username), strings.TrimSpace(req.BaseDN)
	if req.Port == 0 {
		req.Port = activedirectory.DefaultPort
	}
	switch {
	case len(req.Host) > maxADField || !brokerHost.MatchString(req.Host):
		return "Enter the name of the domain controller without a port, such as dc01.example.com"
	case req.Port < 1 || req.Port > 65535:
		return "The port must be between 1 and 65535"
	case req.Username == "":
		return "Enter the user name"
	case len(req.Username) > maxADField || len(req.Password) > maxADField:
		return "The user name or the password is too long"
	case req.CertFingerprint != "" && !certFingerprint.MatchString(req.CertFingerprint):
		return "Invalid certificate fingerprint"
	}
	if _, err := ldap.ParseDN(req.BaseDN); err != nil || len(req.BaseDN) > maxADField {
		return "The search base must look like OU=Servers,DC=example,DC=com"
	}
	if err := netguard.ValidateLocalURL("https://" + net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))); err != nil {
		return "Invalid address: " + err.Error()
	}
	return ""
}

// isInactive reports whether an account is disabled or has not been used for a long time.
func isInactive(c *db.AdComputer) bool {
	used := c.LastLogonAt
	if !used.Valid {
		used = c.CreatedAt
	}
	return !c.Enabled || used.Valid && time.Since(used.Time) > inactiveAfter
}

func adComputerResponse(c *db.AdComputer) map[string]any {
	return map[string]any{
		"id": c.ID, "name": c.Name, "dns_name": c.DnsName, "ou": c.Ou, "description": c.Description, "managed_by": c.ManagedBy,
		"os": c.Os, "os_version": c.OsVersion, "enabled": c.Enabled, "inactive": isInactive(c),
		"last_logon_at": pgTimeToISOPtr(c.LastLogonAt), "created_at": pgTimeToISOPtr(c.CreatedAt),
	}
}

// Get handles GET /active-directory.
func (h *ActiveDirectoryHandler) Get(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	conn, err := q.GetADConnection(r.Context())
	if errors.Is(err, pgx.ErrNoRows) {
		JSON(w, http.StatusOK, map[string]any{"connected": false})
		return
	}
	if err != nil {
		h.fail(w, "load connection", err)
		return
	}
	overview, err := activedirectory.Load(r.Context(), q)
	if err != nil {
		h.fail(w, "load computers", err)
		return
	}
	missing, inactive := 0, 0
	for i := range overview.Computers {
		c := &overview.Computers[i]
		switch {
		case overview.Linked[c.ID]:
		case isInactive(c):
			inactive++
		default:
			missing++
		}
	}
	out := map[string]any{
		"connected": true, "last_success_at": pgTimeToISOPtr(conn.LastSuccessAt), "last_error": conn.LastError,
		"computers": len(overview.Computers), "linked": len(overview.Linked), "missing": missing, "missing_inactive": inactive,
	}
	if roleHas(r, h.permissions, func(p *models.RolePermission) bool { return p.CanManageSettings }) {
		out["connection"] = map[string]any{
			"host": conn.Host, "port": conn.Port, "cert_fingerprint": conn.CertFingerprint, "username": conn.Username, "base_dn": conn.BaseDn,
		}
	}
	JSON(w, http.StatusOK, out)
}

// SaveConnection handles PUT /active-directory/connection. It saves a connection only if it works.
func (h *ActiveDirectoryHandler) SaveConnection(w http.ResponseWriter, r *http.Request) {
	var req adConnectionRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if msg := req.validate(); msg != "" {
		Error(w, http.StatusBadRequest, msg)
		return
	}
	if h.enc == nil {
		Error(w, http.StatusServiceUnavailable, "The server has no key to encrypt the password with")
		return
	}
	d := h.db.DB(r.Context())
	if req.Password == "" {
		old, err := d.Queries.GetADConnection(r.Context())
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			h.fail(w, "load connection", err)
			return
		}
		// Otherwise the saved password could be sent to a server of someone's choice.
		if err != nil || req.Host != old.Host || req.Port != old.Port || req.Username != old.Username {
			Error(w, http.StatusBadRequest, "Enter the password")
			return
		}
		if req.Password, err = h.enc.Decrypt(old.Password); err != nil || req.Password == "" {
			Error(w, http.StatusBadRequest, "The saved password cannot be read any more. Enter it again")
			return
		}
	}
	domain, err := h.read(r.Context(), activedirectory.Server{
		Host: req.Host, Port: int(req.Port), Username: req.Username, Password: req.Password, Fingerprint: req.CertFingerprint, BaseDN: req.BaseDN,
	})
	var cert *hypervisor.CertificateError
	if errors.As(err, &cert) {
		JSON(w, http.StatusConflict, map[string]any{
			"error":       "The certificate of the domain controller is not trusted",
			"certificate": map[string]any{"fingerprint": cert.Fingerprint, "subject": cert.Subject, "not_after": cert.NotAfter.UTC().Format(time.RFC3339)},
		})
		return
	}
	if err != nil {
		Error(w, http.StatusBadGateway, "The connection does not work: "+err.Error())
		return
	}
	password, err := h.enc.Encrypt(req.Password)
	if err != nil {
		h.fail(w, "encrypt password", err)
		return
	}
	conn, err := d.Queries.SaveADConnection(r.Context(), db.SaveADConnectionParams{
		Host: req.Host, Port: req.Port, CertFingerprint: req.CertFingerprint, Username: req.Username, Password: password, BaseDn: req.BaseDN,
	})
	if err == nil {
		err = activedirectory.Store(r.Context(), d, conn.UpdatedAt, domain)
	}
	if err != nil {
		h.fail(w, "save connection", err)
		return
	}
	h.record(r, "ad_connection_saved", map[string]any{"host": conn.Host, "port": conn.Port, "username": conn.Username, "base_dn": conn.BaseDn, "cert_fingerprint": conn.CertFingerprint})
	JSON(w, http.StatusOK, map[string]any{"computers": len(domain.Computers)})
}

// DeleteConnection handles DELETE /active-directory/connection.
func (h *ActiveDirectoryHandler) DeleteConnection(w http.ResponseWriter, r *http.Request) {
	d := h.db.DB(r.Context())
	tx, err := d.Begin(r.Context())
	if err != nil {
		h.fail(w, "delete connection", err)
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	q := d.Queries.WithTx(tx)
	// The connection goes first, because a read of the domain that is about to end waits for it.
	deleted, err := q.DeleteADConnection(r.Context())
	if err == nil {
		err = q.DeleteADComputers(r.Context())
	}
	if err == nil {
		err = q.DeleteADHostLinks(r.Context())
	}
	if err == nil {
		err = q.DeleteADOUs(r.Context())
	}
	if err == nil {
		err = tx.Commit(r.Context())
	}
	if err != nil {
		h.fail(w, "delete connection", err)
		return
	}
	if deleted > 0 {
		h.record(r, "ad_connection_deleted", map[string]any{})
	}
	w.WriteHeader(http.StatusNoContent)
}

// Refresh handles POST /active-directory/refresh and reads the domain now.
func (h *ActiveDirectoryHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	if err := h.service.Refresh(r.Context(), h.db.DB(r.Context())); err != nil {
		h.log.Warn("active directory: refresh", "error", err)
		Error(w, http.StatusBadGateway, "The computers could not be read: "+err.Error())
		return
	}
	JSON(w, http.StatusOK, map[string]bool{"ok": true})
}

var adSortKeys = map[string]func(a, b *db.AdComputer) int{
	"name":      func(a, b *db.AdComputer) int { return compareFold(a.Name, b.Name) },
	"os":        func(a, b *db.AdComputer) int { return compareFold(a.Os, b.Os) },
	"ou":        func(a, b *db.AdComputer) int { return compareFold(a.Ou, b.Ou) },
	"lastLogon": func(a, b *db.AdComputer) int { return a.LastLogonAt.Time.Compare(b.LastLogonAt.Time) },
}

func compareFold(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) }

func isADKind(c *db.AdComputer, kind string) bool {
	os := strings.ToLower(c.Os)
	windows, server := strings.Contains(os, "windows"), strings.Contains(os, "server")
	switch kind {
	case "server":
		return windows && server
	case "client":
		return windows && !server
	case "other":
		return !windows
	}
	return true
}

func matchesSearch(c *db.AdComputer, search string) bool {
	return slices.ContainsFunc([]string{c.Name, c.DnsName, c.Ou, c.Description, c.ManagedBy, c.Os}, func(s string) bool {
		return strings.Contains(strings.ToLower(s), search)
	})
}

// ListComputers handles GET /active-directory/computers: those without a host, or with all=true
// every one. Accounts that are not in use are left out unless inactive=true.
func (h *ActiveDirectoryHandler) ListComputers(w http.ResponseWriter, r *http.Request) {
	page, limit := pageQuery(r)
	overview, err := activedirectory.Load(r.Context(), h.db.DB(r.Context()).Queries)
	if err != nil {
		h.fail(w, "load computers", err)
		return
	}
	found := findComputers(r, overview)
	total := len(found)
	start := min(min(page-1, total)*limit, total)
	items := make([]map[string]any, 0, limit)
	for _, c := range found[start:min(start+limit, total)] {
		item := adComputerResponse(c)
		item["linked"], item["hosts"] = overview.Linked[c.ID], adHosts(overview.Hosts[c.ID])
		items = append(items, item)
	}
	JSON(w, http.StatusOK, map[string]any{"items": items, "page": page, "limit": limit, "total": total})
}

// ExportComputers handles GET /active-directory/export and returns what ListComputers finds as CSV.
func (h *ActiveDirectoryHandler) ExportComputers(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	overview, err := activedirectory.Load(r.Context(), q)
	if err != nil {
		h.fail(w, "load computers", err)
		return
	}
	var linked []string
	for id := range overview.Linked {
		linked = append(linked, overview.Hosts[id][0].ID)
	}
	memberships, err := q.GetHostGroupsForHosts(r.Context(), linked)
	if err != nil {
		h.fail(w, "load groups", err)
		return
	}
	groups := map[string][]string{}
	for _, m := range memberships {
		groups[m.HostID] = append(groups[m.HostID], m.Name)
	}
	c := newCSVExport(w, r, "active-directory", "Computer", "DNS name", "Operating system", "Version", "Organizational unit", "Description", "Managed by",
		"Enabled", "Inactive", "Last sign-in (UTC)", "Created (UTC)", "Agent", "Host", "Host groups")
	for _, it := range findComputers(r, overview) {
		var names []string
		for _, host := range overview.Hosts[it.ID] {
			names = append(names, host.FriendlyName)
		}
		agent, hostGroups := "no", ""
		switch {
		case overview.Linked[it.ID]:
			agent, hostGroups = "yes", strings.Join(groups[overview.Hosts[it.ID][0].ID], ", ")
		case len(names) > 0:
			agent = "not clear"
		}
		c.row(it.Name, it.DnsName, it.Os, it.OsVersion, it.Ou, it.Description, it.ManagedBy, yesNo(it.Enabled), yesNo(isInactive(it)),
			csvTime(it.LastLogonAt), csvTime(it.CreatedAt), agent, strings.Join(names, ", "), hostGroups)
	}
	c.w.Flush()
}

// findComputers returns the computers that match the filters of the request, sorted.
func findComputers(r *http.Request, overview *activedirectory.Overview) []*db.AdComputer {
	f, sortKey, desc := inventoryQuery(r)
	query := r.URL.Query()
	var found []*db.AdComputer
	for i := range overview.Computers {
		c := &overview.Computers[i]
		if (query.Get("all") == "true" || !overview.Linked[c.ID]) && (query.Get("inactive") == "true" || !isInactive(c)) &&
			isADKind(c, query.Get("kind")) && matchesSearch(c, strings.ToLower(f.Search)) {
			found = append(found, c)
		}
	}
	compare := adSortKeys[sortKey]
	if compare == nil {
		compare = adSortKeys["name"]
	}
	slices.SortStableFunc(found, func(a, b *db.AdComputer) int {
		if desc {
			return compare(b, a)
		}
		return compare(a, b)
	})
	return found
}

// GetHost handles GET /active-directory/hosts/{hostId}.
func (h *ActiveDirectoryHandler) GetHost(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	if _, err := q.GetADConnection(r.Context()); errors.Is(err, pgx.ErrNoRows) {
		JSON(w, http.StatusOK, map[string]any{"connected": false})
		return
	} else if err != nil {
		h.fail(w, "load connection", err)
		return
	}
	overview, err := activedirectory.Load(r.Context(), q)
	if err != nil {
		h.fail(w, "load computers", err)
		return
	}
	match := overview.MatchOf(chi.URLParam(r, "hostId"))
	if match == nil {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	out := map[string]any{"connected": true, "mode": adMode(match.Host), "computer": nil}
	if match.Computer != nil {
		out["computer"] = adComputerResponse(match.Computer)
	}
	candidates := make([]map[string]any, len(match.Candidates))
	for i, c := range match.Candidates {
		candidates[i] = adComputerResponse(c)
	}
	out["candidates"] = candidates
	JSON(w, http.StatusOK, out)
}

func adMode(host db.ListADHostsRow) string {
	switch {
	case !host.ByHand:
		return "auto"
	case host.ComputerID == nil:
		return "none"
	}
	return "computer"
}

// SetHost handles PUT /active-directory/hosts/{hostId}.
func (h *ActiveDirectoryHandler) SetHost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode       string `json:"mode"`
		ComputerID string `json:"computer_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	q, hostID := h.db.DB(r.Context()).Queries, chi.URLParam(r, "hostId")
	overview, err := activedirectory.Load(r.Context(), q)
	if err != nil {
		h.fail(w, "load computers", err)
		return
	}
	match := overview.MatchOf(hostID)
	if match == nil {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	meta := map[string]any{"host_id": hostID, "host": match.Host.FriendlyName, "mode": body.Mode}
	switch body.Mode {
	case "auto":
		err = q.DeleteADHostLink(r.Context(), hostID)
	case "none":
		err = q.SetADHostLink(r.Context(), db.SetADHostLinkParams{HostID: hostID})
	case "computer":
		i := slices.IndexFunc(overview.Computers, func(c db.AdComputer) bool { return c.ID == body.ComputerID })
		if i < 0 {
			Error(w, http.StatusBadRequest, "Choose a computer account")
			return
		}
		meta["computer"] = overview.Computers[i].Name
		err = q.SetADHostLink(r.Context(), db.SetADHostLinkParams{HostID: hostID, ComputerID: &body.ComputerID})
	default:
		Error(w, http.StatusBadRequest, "Choose how the computer account of the host is found")
		return
	}
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == "23505":
		Error(w, http.StatusConflict, "This computer account was already chosen for another host")
		return
	case isForeignKeyViolation(err):
		Error(w, http.StatusNotFound, "Host not found")
		return
	case err != nil:
		h.fail(w, "save host", err)
		return
	}
	h.record(r, "ad_host_changed", meta)
	JSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func adHosts(hosts []db.ListADHostsRow) []map[string]any {
	out := make([]map[string]any, len(hosts))
	for i, host := range hosts {
		out[i] = map[string]any{"id": host.ID, "name": host.FriendlyName}
	}
	return out
}

// GetGroups handles GET /active-directory/groups: the organizational units, the chosen one, and
// what comes from it. With ou=<id> it says what would come from another one.
func (h *ActiveDirectoryHandler) GetGroups(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	conn, err := q.GetADConnection(r.Context())
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		h.fail(w, "load connection", err)
		return
	}
	units, err := q.ListADOUs(r.Context())
	if err != nil {
		h.fail(w, "load units", err)
		return
	}
	list := make([]map[string]any, len(units))
	for i, u := range units {
		list[i] = map[string]any{"id": u.ID, "path": u.Path}
	}
	out := map[string]any{"ou_id": conn.GroupOuID, "ous": list, "plan": nil}
	wanted := r.URL.Query().Get("ou")
	if wanted == "" && conn.GroupOuID != nil {
		wanted = *conn.GroupOuID
	}
	if wanted != "" {
		plan, err := activedirectory.PlanGroups(r.Context(), q, wanted, conn.GroupOuID != nil && *conn.GroupOuID == wanted)
		if err != nil {
			h.fail(w, "plan groups", err)
			return
		}
		if plan != nil {
			out["plan"] = groupPlanResponse(plan)
		}
	}
	JSON(w, http.StatusOK, out)
}

func groupPlanResponse(p *activedirectory.GroupPlan) map[string]any {
	groups := make([]map[string]any, len(p.Units))
	for i, u := range p.Units {
		groups[i] = map[string]any{
			"ou_id": u.OU.ID, "path": u.OU.Path, "name": u.Name, "group_id": u.GroupID, "deleted": u.Deleted,
			"hosts": adHosts(u.Hosts), "new_hosts": len(u.Add),
		}
	}
	moved := make([]map[string]any, len(p.Moved))
	for i, m := range p.Moved {
		moved[i] = map[string]any{"id": m.Host.ID, "name": m.Host.FriendlyName, "group": m.Group, "ou": m.OU}
	}
	return map[string]any{"groups": groups, "outside": adHosts(p.Outside), "moved": moved}
}

// SetGroups handles PUT /active-directory/groups. An empty ou_id stops making groups.
func (h *ActiveDirectoryHandler) SetGroups(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OUID string `json:"ou_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	d := h.db.DB(r.Context())
	meta := map[string]any{"enabled": body.OUID != ""}
	var chosen *string
	if body.OUID != "" {
		chosen = &body.OUID
		units, err := d.Queries.ListADOUs(r.Context())
		if err != nil {
			h.fail(w, "load units", err)
			return
		}
		for _, u := range units {
			if u.ID == body.OUID {
				meta["name"] = strings.Join(u.Path, " / ")
			}
		}
	}
	err := activedirectory.ChooseUnit(r.Context(), d, chosen)
	if errors.Is(err, activedirectory.ErrNoUnit) {
		Error(w, http.StatusBadRequest, "Choose an organizational unit")
		return
	}
	if err != nil {
		h.fail(w, "save groups", err)
		return
	}
	h.record(r, "ad_groups_changed", meta)
	JSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *ActiveDirectoryHandler) fail(w http.ResponseWriter, action string, err error) {
	h.log.Error("active directory: "+action, "error", err)
	Error(w, http.StatusInternalServerError, "The request could not be processed")
}

func (h *ActiveDirectoryHandler) record(r *http.Request, event string, meta map[string]any) {
	actor, _ := r.Context().Value(middleware.UserIDKey).(string)
	if err := h.audit.Record(r.Context(), newAuditEntry(r, event, actor, "", true, meta)); err != nil {
		h.log.Error("active directory: audit", "event", event, "error", err)
	}
}
