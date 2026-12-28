package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vmsnapshot"
	"github.com/hibiken/asynq"
)

const (
	rollbackPollInterval = 5 * time.Second
	rollbackStepTimeout  = 2 * time.Minute
)

// VMRollbackPayload names a rollback.
type VMRollbackPayload struct {
	RollbackID string `json:"rollback_id"`
	Host       string `json:"host,omitempty"`
}

// NewVMRollbackTask creates a task that does one step of a rollback. If it is lost, the pass over
// the snapshots each minute carries on.
func NewVMRollbackTask(p VMRollbackPayload) (*asynq.Task, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return asynq.NewTask(TypeVMRollback, payload, asynq.Queue(QueueVMSnapshots), asynq.MaxRetry(0), asynq.Timeout(rollbackStepTimeout)), nil
}

// VMRollbackHandler returns VMs to a snapshot.
type VMRollbackHandler struct {
	defaultDB   *database.DB
	poolCache   *hostctx.PoolCache
	queueClient taskEnqueuer
	snapshots   *vmsnapshot.Service
	log         *slog.Logger
}

// NewVMRollbackHandler creates the handler.
func NewVMRollbackHandler(defaultDB *database.DB, poolCache *hostctx.PoolCache, queueClient taskEnqueuer, snapshots *vmsnapshot.Service, log *slog.Logger) *VMRollbackHandler {
	return &VMRollbackHandler{defaultDB: defaultDB, poolCache: poolCache, queueClient: queueClient, snapshots: snapshots, log: log}
}

// ProcessTask implements asynq.Handler.
func (h *VMRollbackHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p VMRollbackPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("vm rollback: %w", err)
	}
	ctx, d, err := resolveDBForHost(ctx, p.Host, h.defaultDB, h.poolCache)
	if err != nil {
		return err
	}
	ended, err := h.snapshots.AdvanceRollback(ctx, d, p.RollbackID)
	if err != nil {
		h.log.Error("vm rollback: step", "rollback_id", p.RollbackID, "error", err)
	}
	if ended {
		return nil
	}
	next, err := NewVMRollbackTask(p)
	if err != nil {
		return err
	}
	_, err = h.queueClient.Enqueue(next, asynq.ProcessIn(rollbackPollInterval))
	return err
}
