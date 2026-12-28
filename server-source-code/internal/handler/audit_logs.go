package handler

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	defaultAuditPage = 50
	maxAuditPage     = 200
	maxAuditOffset   = 1_000_000
)

// AuditLogsHandler shows the audit log and records changes in it.
type AuditLogsHandler struct {
	db    database.DBProvider
	audit *store.AuditLogsStore
	log   *slog.Logger
}

// NewAuditLogsHandler creates the handler.
func NewAuditLogsHandler(db database.DBProvider, audit *store.AuditLogsStore, log *slog.Logger) *AuditLogsHandler {
	return &AuditLogsHandler{db: db, audit: audit, log: log}
}

// List handles GET /audit-logs.
func (h *AuditLogsHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	text := func(key string) *string { return nilIfBlank(strings.TrimSpace(q.Get(key))) }
	number := func(key string, fallback, least, most int) int32 {
		n, err := strconv.Atoi(q.Get(key))
		if err != nil {
			n = fallback
		}
		return int32(min(max(n, least), most))
	}
	params := db.ListAuditLogsParams{
		UserName: text("user"), Event: text("event"), Search: text("search"),
		PageLimit: number("limit", defaultAuditPage, 1, maxAuditPage), PageOffset: number("offset", 0, 0, maxAuditOffset),
	}
	for key, dst := range map[string]*pgtype.Timestamp{"since": &params.Since, "until": &params.Until} {
		if v := q.Get(key); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				Error(w, http.StatusBadRequest, key+" must be a date and time such as 2026-01-31T00:00:00Z")
				return
			}
			*dst = pgtype.Timestamp{Time: t.UTC(), Valid: true}
		}
	}
	rows, err := h.db.DB(r.Context()).Queries.ListAuditLogs(r.Context(), params)
	if err != nil {
		h.fail(w, err)
		return
	}
	var total int64
	entries := make([]map[string]any, len(rows))
	for i, row := range rows {
		a := row.AuditLog
		total = row.Total
		var details map[string]any
		if a.Details != nil {
			// Anything else than an object is not from this server and is left out.
			_ = json.Unmarshal([]byte(*a.Details), &details)
		}
		entries[i] = map[string]any{
			"id": a.ID, "event": a.Event, "success": a.Success, "created_at": pgTimeToISO(a.CreatedAt), "ip_address": a.IpAddress,
			"user_id": a.UserID, "user_name": a.UserName, "target_name": a.TargetName, "details": details,
		}
	}
	JSON(w, http.StatusOK, map[string]any{"entries": entries, "total": total})
}

// Filters handles GET /audit-logs/filters: the users and events that occur in the log.
func (h *AuditLogsHandler) Filters(w http.ResponseWriter, r *http.Request) {
	q := h.db.DB(r.Context()).Queries
	users, err := q.ListAuditLogUserNames(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	events, err := q.ListAuditLogEvents(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	JSON(w, http.StatusOK, map[string]any{"users": append([]string{}, users...), "events": append([]string{}, events...)})
}

func (h *AuditLogsHandler) fail(w http.ResponseWriter, err error) {
	h.log.Error("audit logs: list", "error", err)
	Error(w, http.StatusInternalServerError, "The audit log could not be loaded")
}
