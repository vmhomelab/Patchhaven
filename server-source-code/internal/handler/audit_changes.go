package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

const (
	maxAuditBody    = 256 << 10
	maxAuditTargets = 500 // rows looked up for one request
	maxAuditNames   = 50  // names stored in one record
	maxAuditValue   = 200 // characters of a value
	auditRoutePath  = "/api/v1"
)

// auditSubject is a kind of thing that requests change.
type auditSubject struct {
	table string
	key   string // column that the request identifies it with; empty for the only row
	name  string // SQL for its name
	// columns limits the comparison before and after a change, for rows that agents also write to.
	columns []string
	noDiff  bool
	body    []string // fields of the request body that identify it, when the path does not
}

var auditSubjects = map[string]auditSubject{
	"host": {table: "hosts", key: "id", name: "t.friendly_name", body: []string{"host_id", "hostId", "host_ids", "hostIds"}, columns: []string{
		"friendly_name", "ip", "hostname", "notes", "primary_interface", "auto_update", "host_down_alerts_enabled", "docker_enabled",
		"compliance_enabled", "compliance_on_demand_only", "compliance_openscap_enabled", "compliance_docker_bench_enabled", "compliance_default_profile_id",
	}},
	"host_group":          {table: "host_groups", key: "id", name: "t.name", body: []string{"groupIds", "hostGroupIds"}},
	"user":                {table: "users", key: "id", name: "t.username"},
	"role":                {table: "role_permissions", key: "role", name: "t.role"},
	"settings":            {table: "settings", name: "''"},
	"vulnerability_check": {table: "vuln_settings", name: "''", columns: []string{"enabled"}},
	"token":               {table: "auto_enrollment_tokens", key: "id", name: "t.token_name"},
	"repository":          {table: "repositories", key: "id", name: "t.name"},
	"policy":              {table: "patch_policies", key: "id", name: "t.name"},
	"patch_run":           {table: "patch_runs", key: "id", name: "(SELECT h.friendly_name FROM hosts h WHERE h.id = t.host_id)", noDiff: true},
	"alert":               {table: "alerts", key: "id", name: "t.title", noDiff: true, body: []string{"alertIds"}},
	"alert_type":          {table: "alert_config", key: "alert_type", name: "t.alert_type"},
	"destination":         {table: "notification_destinations", key: "id", name: "t.display_name"},
	"event_rule":          {table: "notification_routes", key: "id", name: "(SELECT d.display_name FROM notification_destinations d WHERE d.id = t.destination_id)"},
	"report":              {table: "scheduled_reports", key: "id", name: "t.name"},
	"container":           {table: "docker_containers", key: "id", name: "t.name", noDiff: true},
	"image":               {table: "docker_images", key: "id", name: "t.repository || ':' || t.tag", noDiff: true},
	"volume":              {table: "docker_volumes", key: "id", name: "t.name", noDiff: true},
	"network":             {table: "docker_networks", key: "id", name: "t.name", noDiff: true},
}

type auditRoute struct {
	event   string
	subject string // key of auditSubjects, or empty
	param   string // path parameter with its id; "self" is the user who sent the request
}

// auditRoutes names the requests that change something. A request in neither
// table is recorded as "other_change", unless its handler writes a record.
var auditRoutes = map[string]auditRoute{
	"PUT /auth/profile":                 {"profile_updated", "user", "self"},
	"PUT /auth/change-password":         {"password_changed", "user", "self"},
	"DELETE /auth/sessions":             {"sessions_revoked", "user", "self"},
	"DELETE /auth/sessions/{sessionId}": {"session_revoked", "user", "self"},
	"DELETE /auth/trusted-devices":      {"trusted_devices_revoked", "user", "self"},
	"DELETE /auth/trusted-devices/{id}": {"trusted_device_revoked", "user", "self"},
	"POST /auth/discord/link":           {"discord_link_started", "user", "self"},
	"POST /auth/discord/unlink":         {"discord_unlinked", "user", "self"},
	"POST /tfa/verify-setup":            {"tfa_enabled", "user", "self"},
	"POST /tfa/disable":                 {"tfa_disabled", "user", "self"},
	"POST /tfa/regenerate-backup-codes": {"tfa_backup_codes_regenerated", "user", "self"},
	"POST /auth/ssh-ticket":             {"ssh_terminal_opened", "host", ""},
	"POST /auth/rdp-ticket":             {"rdp_session_opened", "host", ""},

	"POST /auth/admin/users":                         {"user_created", "user", ""},
	"PUT /auth/admin/users/{userId}":                 {"user_updated", "user", "userId"},
	"DELETE /auth/admin/users/{userId}":              {"user_deleted", "user", "userId"},
	"POST /auth/admin/users/{userId}/reset-password": {"user_password_reset", "user", "userId"},
	"PUT /permissions/roles/{role}":                  {"role_saved", "role", "role"},
	"DELETE /permissions/roles/{role}":               {"role_deleted", "role", "role"},

	"PUT /settings":                                                {"settings_updated", "settings", ""},
	"PATCH /settings":                                              {"settings_updated", "settings", ""},
	"PATCH /settings/environment/{key}":                            {"environment_setting_updated", "settings", ""},
	"POST /settings/logos/upload":                                  {"logo_uploaded", "", ""},
	"POST /settings/logos/reset":                                   {"logo_reset", "", ""},
	"PUT /auth/discord/settings":                                   {"discord_settings_updated", "settings", ""},
	"PUT /auth/oidc/settings":                                      {"sso_settings_updated", "settings", ""},
	"POST /auth/oidc/settings/import-from-env":                     {"sso_settings_imported", "settings", ""},
	"PUT /vulnerabilities/settings":                                {"vulnerability_check_switched", "vulnerability_check", ""},
	"PUT /ai/settings":                                             {"ai_settings_updated", "settings", ""},
	"POST /auto-enrollment/tokens":                                 {"api_token_created", "token", ""},
	"PATCH /auto-enrollment/tokens/{tokenId}":                      {"api_token_updated", "token", "tokenId"},
	"DELETE /auto-enrollment/tokens/{tokenId}":                     {"api_token_deleted", "token", "tokenId"},
	"POST /automation/trigger/{jobType}":                           {"automation_job_started", "", ""},
	"POST /me/billing/tier-change":                                 {"billing_tier_changed", "", ""},
	"POST /hosts/create":                                           {"host_created", "host", ""},
	"PUT /hosts/{hostId}/groups":                                   {"host_groups_assigned", "host", "hostId"},
	"PUT /hosts/bulk/groups":                                       {"host_groups_assigned", "host", ""},
	"PATCH /hosts/{hostId}/friendly-name":                          {"host_renamed", "host", "hostId"},
	"PATCH /hosts/{hostId}/notes":                                  {"host_notes_updated", "host", "hostId"},
	"PATCH /hosts/{hostId}/connection":                             {"host_connection_updated", "host", "hostId"},
	"PATCH /hosts/{hostId}/primary-interface":                      {"host_primary_interface_updated", "host", "hostId"},
	"PATCH /hosts/{hostId}/auto-update":                            {"host_agent_auto_update_switched", "host", "hostId"},
	"PATCH /hosts/{hostId}/host-down-alerts":                       {"host_down_alerts_switched", "host", "hostId"},
	"POST /hosts/{hostId}/force-agent-update":                      {"host_agent_update_started", "host", "hostId"},
	"DELETE /hosts/{hostId}":                                       {"host_deleted", "host", "hostId"},
	"DELETE /hosts/bulk":                                           {"host_deleted", "host", ""},
	"DELETE /api/hosts/{id}":                                       {"host_deleted", "host", "id"},
	"POST /hosts/{hostId}/regenerate-credentials":                  {"host_credentials_regenerated", "host", "hostId"},
	"POST /hosts/{hostId}/identity-conflict/dismiss":               {"host_identity_conflict_dismissed", "host", "hostId"},
	"POST /hosts/{hostId}/integrations/{integrationName}/toggle":   {"host_integration_switched", "host", "hostId"},
	"POST /hosts/{hostId}/integrations/apply-pending-config":       {"host_integrations_applied", "host", "hostId"},
	"POST /hosts/{hostId}/integrations/compliance/mode":            {"host_compliance_updated", "host", "hostId"},
	"POST /hosts/{hostId}/integrations/compliance/scanners":        {"host_compliance_updated", "host", "hostId"},
	"POST /hosts/{hostId}/integrations/compliance/default-profile": {"host_compliance_updated", "host", "hostId"},
	"POST /host-groups":                                            {"host_group_created", "host_group", ""},
	"PUT /host-groups/{id}":                                        {"host_group_updated", "host_group", "id"},
	"DELETE /host-groups/{id}":                                     {"host_group_deleted", "host_group", "id"},

	"PATCH /repositories/host/{hostId}/repository/{repositoryId}": {"host_repository_switched", "repository", "repositoryId"},
	"DELETE /repositories/cleanup/orphaned":                       {"orphaned_repositories_deleted", "", ""},
	"PUT /repositories/{repositoryId}":                            {"repository_updated", "repository", "repositoryId"},
	"DELETE /repositories/{repositoryId}":                         {"repository_deleted", "repository", "repositoryId"},

	"POST /compliance/trigger/{hostId}":                {"compliance_scan_started", "host", "hostId"},
	"POST /compliance/trigger/bulk":                    {"compliance_scan_started", "host", ""},
	"POST /compliance/cancel/{hostId}":                 {"compliance_scan_cancelled", "host", "hostId"},
	"POST /compliance/install-scanner/{hostId}":        {"compliance_scanner_install_started", "host", "hostId"},
	"POST /compliance/install-scanner/{hostId}/cancel": {"compliance_scanner_install_cancelled", "host", "hostId"},
	"POST /compliance/upgrade-ssg/{hostId}":            {"compliance_scanner_upgrade_started", "host", "hostId"},
	"POST /compliance/remediate/{hostId}":              {"compliance_remediation_started", "host", "hostId"},
	"POST /compliance/scans/cleanup":                   {"compliance_scans_cleaned_up", "", ""},

	"POST /patching/trigger":                                    {"patch_run_started", "host", ""},
	"POST /patching/runs/{id}/approve":                          {"patch_run_approved", "patch_run", "id"},
	"POST /patching/runs/{id}/retry-validation":                 {"patch_run_validation_retried", "patch_run", "id"},
	"POST /patching/runs/{id}/stop":                             {"patch_run_stopped", "patch_run", "id"},
	"DELETE /patching/runs/{id}":                                {"patch_run_deleted", "patch_run", "id"},
	"POST /patching/host-vms/match":                             {"host_vms_matched", "", ""},
	"POST /patching/policies":                                   {"patch_policy_created", "policy", ""},
	"PUT /patching/policies/{id}":                               {"patch_policy_updated", "policy", "id"},
	"DELETE /patching/policies/{id}":                            {"patch_policy_deleted", "policy", "id"},
	"POST /patching/policies/{id}/assignments":                  {"patch_policy_assigned", "policy", "id"},
	"DELETE /patching/policies/{id}/assignments/{assignmentId}": {"patch_policy_unassigned", "policy", "id"},
	"POST /patching/policies/{id}/exclusions":                   {"patch_policy_host_excluded", "policy", "id"},
	"DELETE /patching/policies/{id}/exclusions/{hostId}":        {"patch_policy_host_included", "policy", "id"},

	"POST /alerts/bulk-delete":        {"alert_deleted", "alert", ""},
	"POST /alerts/bulk-action":        {"alert_updated", "alert", ""},
	"POST /alerts/{id}/action":        {"alert_updated", "alert", "id"},
	"POST /alerts/{id}/assign":        {"alert_assigned", "alert", "id"},
	"POST /alerts/{id}/unassign":      {"alert_unassigned", "alert", "id"},
	"DELETE /alerts/{id}":             {"alert_deleted", "alert", "id"},
	"PUT /alerts/config/{alertType}":  {"alert_settings_updated", "alert_type", "alertType"},
	"POST /alerts/config/bulk-update": {"alert_settings_updated", "", ""},
	"POST /alerts/cleanup":            {"alert_cleanup_started", "", ""},

	"POST /notifications/destinations":                   {"notification_destination_created", "destination", ""},
	"PUT /notifications/destinations/{id}":               {"notification_destination_updated", "destination", "id"},
	"DELETE /notifications/destinations/{id}":            {"notification_destination_deleted", "destination", "id"},
	"POST /notifications/routes":                         {"notification_rule_created", "event_rule", ""},
	"PUT /notifications/routes/{id}":                     {"notification_rule_updated", "event_rule", "id"},
	"DELETE /notifications/routes/{id}":                  {"notification_rule_deleted", "event_rule", "id"},
	"POST /notifications/scheduled-reports":              {"scheduled_report_created", "report", ""},
	"PUT /notifications/scheduled-reports/{id}":          {"scheduled_report_updated", "report", "id"},
	"DELETE /notifications/scheduled-reports/{id}":       {"scheduled_report_deleted", "report", "id"},
	"POST /notifications/scheduled-reports/{id}/run-now": {"scheduled_report_sent", "report", "id"},

	"DELETE /docker/containers/{id}": {"docker_container_deleted", "container", "id"},
	"DELETE /docker/images/{id}":     {"docker_image_deleted", "image", "id"},
	"DELETE /docker/volumes/{id}":    {"docker_volume_deleted", "volume", "id"},
	"DELETE /docker/networks/{id}":   {"docker_network_deleted", "network", "id"},
}

// auditIgnored are requests that need no record here, because they only read,
// refresh, test or keep personal display settings, or are recorded elsewhere.
var auditIgnored = map[string]bool{
	"POST /release-notes-acceptance/accept":                       true,
	"POST /me/billing/portal":                                     true,
	"POST /me/billing/sync":                                       true,
	"POST /me/billing/tier-change/preview":                        true,
	"POST /auth/logout":                                           true,
	"POST /auth/heartbeat":                                        true,
	"PATCH /user/preferences":                                     true,
	"PUT /dashboard-preferences":                                  true,
	"PUT /dashboard-preferences/layout":                           true,
	"POST /ai/test":                                               true,
	"POST /ai/assist":                                             true,
	"POST /ai/complete":                                           true,
	"POST /agent/version/check":                                   true,
	"POST /vulnerabilities/sync":                                  true,
	"POST /active-directory/refresh":                              true,
	"POST /agent/version/refresh":                                 true,
	"POST /hosts/bulk/fetch-report":                               true,
	"POST /hosts/{hostId}/fetch-report":                           true,
	"POST /hosts/{hostId}/refresh-integration-status":             true,
	"POST /hosts/{hostId}/refresh-docker":                         true,
	"POST /hosts/{hostId}/docker-image-check":                     true,
	"POST /hosts/{hostId}/integrations/compliance/request-status": true,
	"POST /docker/image-checks/run":                               true,
	"POST /notifications/test":                                    true,
	"POST /notifications/destinations/{id}/test-smtp":             true,

	// Their handlers write a record when something changed.
	"POST /hosts/{hostId}/services-down/dismiss":  true,
	"PUT /hosts/{hostId}/agent-options":           true,
	"POST /patching/schedules":                    true,
	"PUT /patching/schedules/{id}":                true,
	"DELETE /patching/schedules/{id}":             true,
	"POST /patching/schedules/{id}/run":           true,
	"POST /patching/scripts":                      true,
	"PUT /patching/scripts/{id}":                  true,
	"DELETE /patching/scripts/{id}":               true,
	"POST /patching/exclusions":                   true,
	"PUT /patching/exclusions/{id}":               true,
	"DELETE /patching/exclusions/{id}":            true,
	"POST /patching/hypervisors":                  true,
	"PUT /patching/hypervisors/{id}":              true,
	"DELETE /patching/hypervisors/{id}":           true,
	"PUT /patching/host-vms/{hostId}":             true,
	"DELETE /patching/host-vms/{hostId}":          true,
	"DELETE /patching/snapshots/{id}":             true,
	"POST /patching/host-vms/{hostId}/console":    true,
	"POST /patching/prtg/servers":                 true,
	"PUT /patching/prtg/servers/{id}":             true,
	"DELETE /patching/prtg/servers/{id}":          true,
	"PUT /patching/prtg/hosts/{hostId}":           true,
	"PUT /active-directory/connection":            true,
	"DELETE /active-directory/connection":         true,
	"PUT /active-directory/hosts/{hostId}":        true,
	"PUT /active-directory/groups":                true,
	"PUT /hosts/{hostId}/vnc":                     true,
	"DELETE /hosts/{hostId}/vnc":                  true,
	"POST /host-commands/{id}/cancel":             true,
	"POST /host-commands/powershell":              true,
	"POST /host-commands/reboot":                  true,
	"POST /host-commands/uninstall-update":        true,
	"POST /host-commands/unblock-update":          true,
	"POST /auth/admin/users/{userId}/unlink-oidc": true,
	"POST /auth/admin/users/{userId}/reset-tfa":   true,
	"POST /docker/containers/update":              true,
	"PUT /docker/containers/{id}/auto-update":     true,
	"PUT /docker/auto-updates":                    true,
}

// auditBodyFields are the fields of a request that are worth keeping and never hold a secret.
var auditBodyFields = []string{
	"name", "friendly_name", "username", "display_name", "email", "role", "token_name", "action", "enabled", "mode", "isEnabled",
	"patch_type", "package_name", "package_names", "dry_run", "pending_approval", "logoType", "target_type", "channel_type",
}

var auditNameFields = []string{"name", "friendly_name", "username", "display_name", "token_name"}

var (
	auditNoise  = regexp.MustCompile(`^(id|created_at|updated_at|last_.*|next_run_at|metrics_last_sent)$`)
	auditSecret = regexp.MustCompile(`(?i)pass|secret|token|key|hash|credential|encrypted|backup|private|_data$`)
	auditLogin  = regexp.MustCompile(`://[^/\s]*@`)
)

type auditRow struct {
	id, name string
	data     map[string]any
}

// RecordChanges is middleware that writes an audit record for each request that
// changed something, unless the handler wrote one itself. It must run after
// routing and authentication.
func (h *AuditLogsHandler) RecordChanges(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		pattern := r.Method + " " + strings.TrimPrefix(chi.RouteContext(r.Context()).RoutePattern(), auditRoutePath)
		if auditIgnored[pattern] {
			next.ServeHTTP(w, r)
			return
		}
		route, listed := auditRoutes[pattern]
		body := peekAuditBody(r)
		subject := auditSubjects[route.subject]
		ids := auditTargetIDs(r, route, subject, body)
		before := h.auditRows(r.Context(), subject, ids)
		meta := h.auditMetadata(r, route, body)

		ctx, recorded := store.WithAuditMark(r.Context())
		ww := chimiddleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r.WithContext(ctx))
		if recorded() || ww.Status() >= http.StatusBadRequest {
			return
		}

		// The change is done, so it is recorded even if the client is gone by now.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		defer cancel()
		if !listed {
			route.event = "other_change"
			meta["request"] = pattern
		}
		if len(before) == 1 && !subject.noDiff && r.Method != http.MethodDelete {
			if after := h.auditRows(ctx, subject, ids); len(after) == 1 {
				if changes := auditChanges(before[0].data, after[0].data, subject.columns); len(changes) > 0 {
					meta["changes"] = changes
				}
			}
		}
		actor, _ := ctx.Value(middleware.UserIDKey).(string)
		entry := newAuditEntry(r, route.event, actor, "", true, meta)
		if token, ok := ctx.Value(middleware.ApiTokenKey).(*db.AutoEnrollmentToken); ok && actor == "" {
			entry.ActorName = "API token " + token.TokenName
		}
		switch {
		case len(before) == 1:
			entry.TargetName = before[0].name
			if route.subject == "user" {
				entry.TargetUserID = before[0].id
			} else if subject.key != "" {
				meta[route.subject+"_id"] = before[0].id
			}
			if route.subject == "host" {
				meta["host_name"] = before[0].name
			}
		case len(before) > 1:
			meta["count"] = len(before)
			meta[route.subject+"_names"] = auditNames(before)
		default:
			for _, field := range auditNameFields {
				if name, _ := meta[field].(string); name != "" && entry.TargetName == "" {
					entry.TargetName = name
				}
			}
		}
		if err := h.audit.Record(ctx, entry); err != nil {
			h.log.Error("audit: change not recorded", "event", route.event, "user_id", actor, "error", err)
		}
	})
}

// peekAuditBody reads a JSON object from the body and leaves the body as it was.
func peekAuditBody(r *http.Request) map[string]any {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	// A read error is not lost: the original body returns it again to the handler.
	b, err := io.ReadAll(io.LimitReader(r.Body, maxAuditBody+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
	if err != nil || len(b) > maxAuditBody {
		return nil
	}
	var body map[string]any
	if json.Unmarshal(b, &body) != nil {
		return nil
	}
	return body
}

func auditTargetIDs(r *http.Request, route auditRoute, subject auditSubject, body map[string]any) []string {
	switch route.param {
	case "":
		var ids []string
		for _, field := range subject.body {
			ids = append(ids, auditStrings(body[field])...)
		}
		return uniqueSorted(ids)
	case "self":
		id, _ := r.Context().Value(middleware.UserIDKey).(string)
		return []string{id}
	default:
		return []string{chi.URLParam(r, route.param)}
	}
}

// auditStrings returns a string, or the strings of a list.
func auditStrings(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// auditRows loads the things with these ids. The log is not worth failing the
// request for, so an error only means fewer details.
func (h *AuditLogsHandler) auditRows(ctx context.Context, subject auditSubject, ids []string) []auditRow {
	if subject.table == "" || (subject.key != "" && len(ids) == 0) {
		return nil
	}
	if len(ids) > maxAuditTargets {
		ids = ids[:maxAuditTargets]
	}
	// Only constants from auditSubjects are put into the statement. Images are not worth transferring.
	key, where, args := "''", "true", []any{}
	if subject.key != "" {
		key, where, args = "t."+subject.key, "t."+subject.key+" = ANY($1::text[])", []any{ids}
	}
	rows, err := h.db.DB(ctx).Raw(ctx, "SELECT "+key+", COALESCE("+subject.name+", ''), to_jsonb(t) - '{logo_dark_data,logo_light_data,favicon_data}'::text[] FROM "+subject.table+" t WHERE "+where+" ORDER BY 2, 1", args...)
	if err != nil {
		h.log.Warn("audit: lookup", "table", subject.table, "error", err)
		return nil
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var row auditRow
		if err := rows.Scan(&row.id, &row.name, &row.data); err != nil {
			h.log.Warn("audit: lookup", "table", subject.table, "error", err)
			return nil
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		h.log.Warn("audit: lookup", "table", subject.table, "error", err)
	}
	return out
}

// auditMetadata collects what the request itself says about the change.
func (h *AuditLogsHandler) auditMetadata(r *http.Request, route auditRoute, body map[string]any) map[string]any {
	meta := map[string]any{}
	for _, field := range auditBodyFields {
		switch v := body[field].(type) {
		case string:
			if v != "" {
				meta[field] = truncateForLog(v, maxAuditValue)
			}
		case bool:
			meta[field] = v
		case []any:
			if list := auditStrings(v); len(list) > 0 {
				meta[field] = list[:min(len(list), maxAuditNames)]
			}
		}
	}
	params := chi.RouteContext(r.Context()).URLParams
	for i, key := range params.Keys {
		switch key {
		case route.param, "*":
		case "integrationName", "jobType", "key":
			meta[map[string]string{"integrationName": "integration", "jobType": "job", "key": "setting"}[key]] = truncateForLog(params.Values[i], maxAuditValue)
		case "hostId":
			meta["host_id"] = truncateForLog(params.Values[i], maxAuditValue)
		}
	}
	// Groups that hosts are put into, and what a policy is assigned to.
	if route.subject != "host_group" {
		groups := auditSubjects["host_group"]
		var ids []string
		for _, field := range groups.body {
			ids = append(ids, auditStrings(body[field])...)
		}
		if rows := h.auditRows(r.Context(), groups, ids); len(rows) > 0 {
			meta["host_groups"] = auditNames(rows)
		}
	}
	if id, ok := body["target_id"].(string); ok {
		for _, subject := range []string{"host", "host_group"} {
			for _, row := range h.auditRows(r.Context(), auditSubjects[subject], []string{id}) {
				meta["assigned_to"] = row.name
			}
		}
	}
	if id, ok := body["host_id"].(string); ok && route.subject == "policy" {
		meta["host_id"] = truncateForLog(id, maxAuditValue)
	}
	return meta
}

func auditNames(rows []auditRow) []string {
	names := make([]string, 0, min(len(rows), maxAuditNames))
	for _, row := range rows[:min(len(rows), maxAuditNames)] {
		names = append(names, row.name)
	}
	return names
}

// auditChanges lists the columns that differ as {"from", "to"}. Secrets and
// long or structured values are only named, with an empty object.
func auditChanges(before, after map[string]any, columns []string) map[string]any {
	changes := map[string]any{}
	for _, column := range slices.Sorted(maps.Keys(after)) {
		from, to := before[column], after[column]
		if auditNoise.MatchString(column) || (columns != nil && !slices.Contains(columns, column)) || reflect.DeepEqual(from, to) {
			continue
		}
		change := map[string]any{}
		if !auditSecret.MatchString(column) && auditPlain(from) && auditPlain(to) {
			change["from"], change["to"] = from, to
		}
		changes[column] = change
	}
	return changes
}

func auditPlain(v any) bool {
	switch v := v.(type) {
	case nil, bool, float64:
		return true
	case string:
		return utf8.RuneCountInString(v) <= maxAuditValue && !auditLogin.MatchString(v)
	}
	return false
}
