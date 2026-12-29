package queue

import (
	"context"
	"log/slog"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/activedirectory"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/hibiken/asynq"
)

const activeDirectoryTimeout = 10 * time.Minute

// ActiveDirectoryHandler reads the computer accounts of the domain again.
type ActiveDirectoryHandler struct {
	defaultDB *database.DB
	poolCache *hostctx.PoolCache
	service   *activedirectory.Service
	log       *slog.Logger
}

// NewActiveDirectoryHandler creates the handler.
func NewActiveDirectoryHandler(defaultDB *database.DB, poolCache *hostctx.PoolCache, service *activedirectory.Service, log *slog.Logger) *ActiveDirectoryHandler {
	return &ActiveDirectoryHandler{defaultDB: defaultDB, poolCache: poolCache, service: service, log: log}
}

// ProcessTask implements asynq.Handler.
func (h *ActiveDirectoryHandler) ProcessTask(ctx context.Context, _ *asynq.Task) error {
	forEachDB(ctx, h.defaultDB, h.poolCache, func(ctx context.Context, d *database.DB, tenantHost string) {
		if err := h.service.Refresh(ctx, d); err != nil {
			h.log.Warn("active directory: refresh", "context", tenantHost, "error", err)
		}
	})
	return nil
}
