package queue

import (
	"context"
	"log/slog"
	"time"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtgpause"
	"github.com/hibiken/asynq"
)

const (
	prtgPausesTimeout = 10 * time.Minute
	// Longer than a pass can take, so that a slow one is never overtaken by the next.
	prtgPausesUniqueWindow = prtgPausesTimeout + time.Minute
)

// PRTGPausesHandler resumes the devices of hosts that are patched or have restarted.
type PRTGPausesHandler struct {
	defaultDB *database.DB
	poolCache *hostctx.PoolCache
	prtg      *prtgpause.Service
	log       *slog.Logger
}

// NewPRTGPausesHandler creates the handler.
func NewPRTGPausesHandler(defaultDB *database.DB, poolCache *hostctx.PoolCache, prtg *prtgpause.Service, log *slog.Logger) *PRTGPausesHandler {
	return &PRTGPausesHandler{defaultDB: defaultDB, poolCache: poolCache, prtg: prtg, log: log}
}

// ProcessTask implements asynq.Handler.
func (h *PRTGPausesHandler) ProcessTask(ctx context.Context, _ *asynq.Task) error {
	forEachDB(ctx, h.defaultDB, h.poolCache, func(ctx context.Context, d *database.DB, tenantHost string) {
		if err := h.prtg.Tend(ctx, d); err != nil {
			h.log.Error("prtg pauses: resume", "context", tenantHost, "error", err)
		}
	})
	return nil
}

// pauseMonitoring pauses the sensors of the host and reports whether the run can still start.
func (h *RunPatchHandler) pauseMonitoring(ctx context.Context, p RunPatchPayload) (bool, error) {
	if !h.prtg.Pause(ctx, h.db.DB(ctx), prtgpause.Work{HostID: p.HostID, RunID: p.PatchRunID}) {
		return true, nil
	}
	// Talking to PRTG takes a moment, and the run may have been stopped meanwhile.
	run, err := h.patchRuns.GetByID(ctx, p.PatchRunID)
	return err == nil && run != nil && run.Status == "queued", err
}
