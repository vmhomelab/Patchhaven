package store

import (
	"context"
	"encoding/json"
	"maps"
	"sync/atomic"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/google/uuid"
)

// AuditEntry is one security audit record. Empty strings are stored as NULL.
type AuditEntry struct {
	Event       string
	ActorUserID string
	// ActorName is only needed when no user is behind the change. Otherwise it is looked up.
	ActorName    string
	TargetUserID string
	// TargetName is what was changed. Without it the name comes from TargetUserID or Metadata.
	TargetName string
	IPAddress  string
	UserAgent  string
	RequestID  string
	Success    bool
	Metadata   map[string]any
}

type auditMarkKey struct{}

// WithAuditMark returns a context for one request, and a function that tells
// whether an audit record was written with it.
func WithAuditMark(ctx context.Context) (context.Context, func() bool) {
	mark := new(atomic.Bool)
	return context.WithValue(ctx, auditMarkKey{}, mark), mark.Load
}

// AuditLogsStore writes security audit records.
type AuditLogsStore struct {
	db database.DBProvider
}

// NewAuditLogsStore creates a new audit logs store.
func NewAuditLogsStore(db database.DBProvider) *AuditLogsStore {
	return &AuditLogsStore{db: db}
}

// Record writes one audit record.
func (s *AuditLogsStore) Record(ctx context.Context, e AuditEntry) error {
	return insertAuditLog(ctx, s.db.DB(ctx).Queries, e)
}

func insertAuditLog(ctx context.Context, q *db.Queries, e AuditEntry) error {
	if hostID, _ := e.Metadata["host_id"].(string); hostID != "" && e.Metadata["host_name"] == nil {
		if name, err := q.GetHostFriendlyName(ctx, hostID); err == nil {
			e.Metadata = maps.Clone(e.Metadata)
			e.Metadata["host_name"] = name
		}
	}
	for _, key := range []string{"name", "container_name", "host_name"} {
		if e.TargetName == "" && e.TargetUserID == "" {
			e.TargetName, _ = e.Metadata[key].(string)
		}
	}
	var details *string
	if len(e.Metadata) > 0 {
		b, err := json.Marshal(e.Metadata)
		if err != nil {
			return err
		}
		s := string(b)
		details = &s
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		ID:           uuid.New().String(),
		Event:        e.Event,
		UserID:       nilIfEmpty(e.ActorUserID),
		TargetUserID: nilIfEmpty(e.TargetUserID),
		IpAddress:    nilIfEmpty(e.IPAddress),
		UserAgent:    nilIfEmpty(e.UserAgent),
		RequestID:    nilIfEmpty(e.RequestID),
		Details:      details,
		Success:      e.Success,
		UserName:     nilIfEmpty(e.ActorName),
		TargetName:   nilIfEmpty(e.TargetName),
	}); err != nil {
		return err
	}
	if mark, ok := ctx.Value(auditMarkKey{}).(*atomic.Bool); ok {
		mark.Store(true)
	}
	return nil
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
