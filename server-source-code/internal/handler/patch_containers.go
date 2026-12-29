package handler

import (
	"context"
	"net/http"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

const containersNotAllowed = "Your role may not update containers"

// SetContainerUpdates attaches what is needed to update the containers of a host after a run.
func (h *PatchingHandler) SetContainerUpdates(db database.DBProvider, agents agentMessenger) {
	h.containerDB, h.agents = db, agents
}

func (h *PatchingHandler) mayUpdateContainers(r *http.Request) bool {
	return mayUpdateContainers(r, h.permissions)
}

func mayUpdateContainers(r *http.Request, permissions *store.PermissionsStore) bool {
	return hostctx.HasModule(r.Context(), "docker") &&
		roleHas(r, permissions, func(p *models.RolePermission) bool { return p.CanManageDocker })
}

// updateRunContainers starts the container updates that follow a finished run.
func (h *PatchingHandler) updateRunContainers(ctx context.Context, host *models.Host, run *db.GetPatchRunByIDRow) {
	if h.containerDB == nil {
		return
	}
	// Whoever approved the run let it happen.
	user := stringPtrValue(run.ApprovedByUserID)
	if user == "" {
		user = stringPtrValue(run.TriggeredByUserID)
	}
	queue.UpdateRunContainers(ctx, h.containerDB, h.agents, h.log, queue.RunContainers{
		PatchRunID: run.ID, HostID: host.ID, ApiID: host.ApiID, UserID: user, RemoveOldImages: run.RemoveOldImages,
	})
}
