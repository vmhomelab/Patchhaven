package handler

import (
	"context"
	"net/http"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

const containersNotAllowed = "Your role may not update containers"

// SetContainerUpdates attaches what is needed to update the containers of a host after a run.
func (h *PatchingHandler) SetContainerUpdates(docker *store.DockerStore, commands *store.HostCommandsStore, agents agentMessenger) {
	h.docker, h.commands, h.agents = docker, commands, agents
}

func (h *PatchingHandler) mayUpdateContainers(r *http.Request) bool {
	return hostctx.HasModule(r.Context(), "docker") &&
		roleHas(r, h.permissions, func(p *models.RolePermission) bool { return p.CanManageDocker })
}

// updateRunContainers starts the update of every container with a known update on the host of
// a finished run. An update that cannot start is recorded as failed, so that the run shows it.
func (h *PatchingHandler) updateRunContainers(ctx context.Context, host *models.Host, run *db.GetPatchRunByIDRow) {
	if h.docker == nil {
		return
	}
	containers, err := h.docker.UpdatableContainers(ctx, host.ID)
	if err != nil {
		h.log.Error("patching: load containers to update", "patch_run_id", run.ID, "error", err)
		return
	}
	// Whoever approved the run let it happen.
	user := stringPtrValue(run.ApprovedByUserID)
	if user == "" {
		user = stringPtrValue(run.TriggeredByUserID)
	}
	for _, c := range containers {
		active, err := h.commands.HasActiveContainerUpdate(ctx, host.ID, c.Name)
		if active {
			continue
		}
		var id string
		if err == nil {
			id, err = h.commands.Create(ctx, host.ID, store.NewHostCommand{
				Kind: store.HostCommandDockerUpdate, ContainerID: c.ContainerID, ContainerName: c.Name,
				RemoveOldImage: run.RemoveOldImages, TimeoutSeconds: store.ContainerUpdateTimeout(len(containers)),
				UserID: user, PatchRunID: run.ID,
			})
		}
		if err != nil {
			h.log.Error("patching: create container update", "patch_run_id", run.ID, "container", c.Name, "error", err)
			continue
		}
		if err := h.agents.SendJSON(host.ApiID, map[string]string{"type": "run_command", "command_id": id}); err != nil {
			h.log.Warn("patching: agent not reached for container update", "patch_run_id", run.ID, "command_id", id, "error", err)
			if err := h.commands.FailPending(ctx, id, "The agent could not be reached"); err != nil {
				h.log.Error("patching: mark container update undelivered", "command_id", id, "error", err)
			}
		}
	}
}
