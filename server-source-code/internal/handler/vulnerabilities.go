package handler

import (
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vulns"
	"github.com/go-chi/chi/v5"
	"github.com/hibiken/asynq"
)

// VulnerabilitiesHandler serves the known vulnerabilities (CVEs) of the hosts.
type VulnerabilitiesHandler struct {
	vulnerabilities *store.VulnerabilitiesStore
	queueClient     *asynq.Client
	log             *slog.Logger
}

// NewVulnerabilitiesHandler creates the handler.
func NewVulnerabilitiesHandler(vulnerabilities *store.VulnerabilitiesStore, queueClient *asynq.Client, log *slog.Logger) *VulnerabilitiesHandler {
	return &VulnerabilitiesHandler{vulnerabilities: vulnerabilities, queueClient: queueClient, log: log}
}

var (
	cveIDRe             = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	vulnerabilityLevels = []string{vulns.SeverityCritical, vulns.SeverityHigh, vulns.SeverityMedium, vulns.SeverityLow, vulns.SeverityUnknown}
)

// Summary handles GET /vulnerabilities/summary.
func (h *VulnerabilitiesHandler) Summary(w http.ResponseWriter, r *http.Request) {
	st, err := h.vulnerabilities.Status(r.Context())
	if err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the vulnerabilities")
		return
	}
	counts, hosts, err := h.vulnerabilities.Counts(r.Context())
	if err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the vulnerabilities")
		return
	}
	// A server that stopped during a check never finishes it.
	running := st.LastStartedAt.Valid && time.Since(st.LastStartedAt.Time) < time.Hour && (!st.LastFinishedAt.Valid || st.LastFinishedAt.Time.Before(st.LastStartedAt.Time))
	JSON(w, http.StatusOK, map[string]any{
		"enabled":         st.Enabled,
		"running":         running,
		"last_started_at": pgTimeToISOPtr(st.LastStartedAt),
		"last_success_at": pgTimeToISOPtr(st.LastSuccessAt),
		"last_error":      st.LastError,
		"counts":          counts,
		"affected_hosts":  hosts,
	})
}

func pageQuery(r *http.Request) (page, limit int) {
	return max(parseIntQuery(r, "page", 1), 1), max(min(parseIntQuery(r, "limit", 50), maxInventoryPageSize), 1)
}

// List handles GET /vulnerabilities.
func (h *VulnerabilitiesHandler) List(w http.ResponseWriter, r *http.Request) {
	f, sortKey, desc := inventoryQuery(r)
	q := r.URL.Query()
	if s := q.Get("severity"); s != "" && !slices.Contains(vulnerabilityLevels, s) {
		Error(w, http.StatusBadRequest, "Unknown severity")
		return
	}
	page, limit := pageQuery(r)
	items, total, err := h.vulnerabilities.List(r.Context(), store.VulnerabilityFilters{
		Search: f.Search, HostID: f.HostID, Severity: q.Get("severity"), Fix: q.Get("fix"),
	}, sortKey, desc, limit, (page-1)*limit)
	if err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the vulnerabilities")
		return
	}
	data := make([]map[string]any, len(items))
	for i, it := range items {
		data[i] = map[string]any{
			"cve":           it.CVE,
			"severity":      it.Severity,
			"cvss":          it.CVSS,
			"summary":       it.Summary,
			"published_at":  pgTimeToISOPtr(it.PublishedAt),
			"first_seen_at": pgTimeToISOPtr(it.FirstSeenAt),
			"packages":      it.Packages,
			"hosts":         it.Hosts,
			"fixable_hosts": it.FixableHosts,
		}
	}
	JSON(w, http.StatusOK, map[string]any{"items": data, "page": page, "limit": limit, "total": total})
}

// Occurrences handles GET /vulnerabilities/{cve}/hosts.
func (h *VulnerabilitiesHandler) Occurrences(w http.ResponseWriter, r *http.Request) {
	cve := strings.ToUpper(chi.URLParam(r, "cve"))
	if !cveIDRe.MatchString(cve) {
		Error(w, http.StatusBadRequest, "Not a CVE number")
		return
	}
	items, err := h.vulnerabilities.Occurrences(r.Context(), cve, r.URL.Query().Get("host"))
	if err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the vulnerability")
		return
	}
	data := make([]map[string]any, len(items))
	for i, it := range items {
		data[i] = map[string]any{
			"host_id":           it.HostID,
			"host_name":         it.HostName,
			"os_type":           it.OSType,
			"package":           it.Package,
			"packages":          it.Packages,
			"installed_version": it.InstalledVersion,
			"fixed_version":     it.FixedVersion,
			"fix_note":          it.FixNote,
			"restart_fixes":     it.RestartFixes,
			"advisory":          it.Advisory,
			"first_seen_at":     pgTimeToISOPtr(it.FirstSeenAt),
		}
	}
	JSON(w, http.StatusOK, map[string]any{"items": data})
}

func hostVulnerabilitiesJSON(it *store.HostVulnerabilities) map[string]any {
	return map[string]any{
		"host_id":    it.HostID,
		"host_name":  it.HostName,
		"os_type":    it.OSType,
		"os_version": it.OSVersion,
		"status":     it.Status,
		"incomplete": it.Incomplete,
		"checked_at": pgTimeToISOPtr(it.CheckedAt),
		"counts":     it.Counts,
	}
}

// Hosts handles GET /vulnerabilities/hosts.
func (h *VulnerabilitiesHandler) Hosts(w http.ResponseWriter, r *http.Request) {
	f, sortKey, desc := inventoryQuery(r)
	page, limit := pageQuery(r)
	items, total, err := h.vulnerabilities.Hosts(r.Context(), f.Search, sortKey, desc, limit, (page-1)*limit)
	if err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the hosts")
		return
	}
	data := make([]map[string]any, len(items))
	for i := range items {
		data[i] = hostVulnerabilitiesJSON(&items[i])
	}
	JSON(w, http.StatusOK, map[string]any{"items": data, "page": page, "limit": limit, "total": total})
}

// Host handles GET /vulnerabilities/hosts/{hostId}.
func (h *VulnerabilitiesHandler) Host(w http.ResponseWriter, r *http.Request) {
	it, err := h.vulnerabilities.Host(r.Context(), chi.URLParam(r, "hostId"))
	if err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the host")
		return
	}
	if it == nil {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	JSON(w, http.StatusOK, hostVulnerabilitiesJSON(it))
}

// UpdateSettings handles PUT /vulnerabilities/settings.
func (h *VulnerabilitiesHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Enabled == nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if err := h.vulnerabilities.SetEnabled(r.Context(), *req.Enabled); err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to save the setting")
		return
	}
	if *req.Enabled && !h.startSync(w, r) {
		return
	}
	JSON(w, http.StatusOK, map[string]any{"enabled": *req.Enabled})
}

// Sync handles POST /vulnerabilities/sync and looks for new vulnerabilities now.
func (h *VulnerabilitiesHandler) Sync(w http.ResponseWriter, r *http.Request) {
	st, err := h.vulnerabilities.Status(r.Context())
	if err != nil {
		h.log.Error("vulnerabilities", "path", r.URL.Path, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the setting")
		return
	}
	if !st.Enabled {
		Error(w, http.StatusConflict, "The vulnerability check is switched off")
		return
	}
	if h.startSync(w, r) {
		JSON(w, http.StatusAccepted, map[string]any{"started": true})
	}
}

func (h *VulnerabilitiesHandler) startSync(w http.ResponseWriter, r *http.Request) bool {
	if err := queue.EnqueueVulnerabilitySync(h.queueClient, hostFromRequest(r)); err != nil {
		Error(w, http.StatusServiceUnavailable, "Failed to start the vulnerability check")
		return false
	}
	return true
}
