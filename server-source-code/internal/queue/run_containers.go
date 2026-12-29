package queue

import (
	"context"
	"log/slog"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// RunContainers is the containers to update on the host of a finished patch run.
type RunContainers struct {
	PatchRunID      string
	HostID          string
	ApiID           string
	UserID          string
	RemoveOldImages bool
}

// UpdateRunContainers starts the update of every container with a known update on the host of
// a finished run.
func UpdateRunContainers(ctx context.Context, d database.DBProvider, agents agentMessenger, log *slog.Logger, r RunContainers) {
	containers, err := store.NewDockerStore(d).UpdatableContainers(ctx, r.HostID)
	if err != nil {
		log.Error("run containers: load containers to update", "patch_run_id", r.PatchRunID, "error", err)
		return
	}
	startRunContainers(ctx, d, agents, log, r, containers)
}

// startRunContainers records an update that cannot start as failed, so that the run shows it.
func startRunContainers(ctx context.Context, d database.DBProvider, agents agentMessenger, log *slog.Logger, r RunContainers, containers []models.DockerContainer) {
	commands := store.NewHostCommandsStore(d)
	for _, c := range containers {
		active, err := commands.HasActiveContainerUpdate(ctx, r.HostID, c.Name)
		if active {
			continue
		}
		var id string
		if err == nil {
			id, err = commands.Create(ctx, r.HostID, store.NewHostCommand{
				Kind: store.HostCommandDockerUpdate, ContainerID: c.ContainerID, ContainerName: c.Name,
				RemoveOldImage: r.RemoveOldImages, TimeoutSeconds: store.ContainerUpdateTimeout(len(containers)),
				UserID: r.UserID, PatchRunID: r.PatchRunID,
			})
		}
		if err != nil {
			log.Error("run containers: create update", "patch_run_id", r.PatchRunID, "container", c.Name, "error", err)
			continue
		}
		if err := agents.SendJSON(r.ApiID, map[string]string{"type": "run_command", "command_id": id}); err != nil {
			log.Warn("run containers: agent not reached", "patch_run_id", r.PatchRunID, "command_id", id, "error", err)
			if err := commands.FailPending(ctx, id, "The agent could not be reached"); err != nil {
				log.Error("run containers: mark update undelivered", "command_id", id, "error", err)
			}
		}
	}
}
