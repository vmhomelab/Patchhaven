package handler

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/config"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/google/uuid"
)

// newPatchContainerFixture adds the patching endpoints to a host with two outdated containers
// and one that is up to date.
func newPatchContainerFixture(t *testing.T) *hostCommandFixture {
	f := newHostCommandFixture(t)
	f.container(f.linux, "web", true)
	f.container(f.linux, "db", true)
	f.container(f.linux, "current", false)
	f.container(f.other, "elsewhere", true)
	perms := store.NewPermissionsStore(f.d)
	if err := perms.UpsertRole(context.Background(), &models.RolePermission{Role: "both", CanViewHosts: true, CanManagePatching: true, CanManageDocker: true}); err != nil {
		t.Fatal(err)
	}
	h := NewPatchingHandler(store.NewPatchRunsStore(f.d), store.NewPatchPoliciesStore(f.d), store.NewPatchPolicyAssignmentsStore(f.d), store.NewPatchPolicyExclusionsStore(f.d),
		store.NewHostsStore(f.d), store.NewSettingsStore(f.d), perms, &config.Config{Timezone: "UTC"}, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.SetContainerUpdates(store.NewDockerStore(f.d), store.NewHostCommandsStore(f.d), f.agents)
	f.router.Post("/trigger", h.Trigger)
	f.router.Post("/runs/{id}/approve", h.ApproveRun)
	f.router.Get("/runs/{id}", h.GetRun)
	f.router.Post("/runs/{id}/output", h.ServePatchOutput)
	return f
}

// finish starts an approved run with container updates and reports how it ended.
func (f *hostCommandFixture) finish(stage string, dryRun bool) string {
	f.t.Helper()
	run := uuid.New().String()
	runs := store.NewPatchRunsStore(f.d)
	if _, err := runs.CreateRun(context.Background(), run, f.linux, "j", "patch_all", nil, nil, nil, dryRun, nil, nil, nil, nil, &store.CreateRunOpts{UpdateContainers: true, RemoveOldImages: true}); err != nil {
		f.t.Fatal(err)
	}
	for _, s := range []string{"running", stage, stage} {
		if code, out := f.do("POST", "/runs/"+run+"/output", "", f.linux, map[string]any{"stage": s, "output": "done"}); code != http.StatusOK {
			f.t.Fatalf("%s = %d %v", s, code, out)
		}
	}
	return run
}

func (f *hostCommandFixture) commandsOf(run string) map[string]map[string]any {
	f.t.Helper()
	_, out := f.do("GET", "/commands?patch_run_id="+run, "docker", "", nil)
	commands := map[string]map[string]any{}
	for _, c := range out["commands"].([]any) {
		m := c.(map[string]any)
		commands[m["container_name"].(string)] = m
	}
	return commands
}

func TestContainersAreUpdatedAfterAPatchRun(t *testing.T) {
	f := newPatchContainerFixture(t)
	run := f.finish("completed", false)
	commands := f.commandsOf(run)
	// The repeated report must not start them again.
	if len(commands) != 2 || commands["web"] == nil || commands["db"] == nil || len(f.agents.sent) != 2 {
		t.Fatalf("commands = %v, sent = %v", commands, f.agents.sent)
	}
	if _, cmd := f.do("POST", "/agent/"+commands["web"]["id"].(string)+"/claim", "", f.linux, nil); cmd["kind"] != "docker_update" || cmd["remove_old_image"] != true || cmd["timeout_seconds"] != float64(2*60*60) {
		t.Errorf("claim = %v", cmd)
	}
	// Containers that are still being updated are left alone by the next run.
	if commands := f.commandsOf(f.finish("completed", false)); len(commands) != 0 {
		t.Errorf("updated twice at once: %v", commands)
	}
}

func TestContainersStayAfterAFailedRunOrADryRun(t *testing.T) {
	f := newPatchContainerFixture(t)
	f.finish("failed", false)
	f.finish("validated", true)
	if len(f.agents.sent) != 0 {
		t.Errorf("sent = %v", f.agents.sent)
	}
}

func TestContainerUpdatesOfARunShowThatTheAgentIsAway(t *testing.T) {
	f := newPatchContainerFixture(t)
	f.agents.err = io.ErrClosedPipe
	commands := f.commandsOf(f.finish("completed", false))
	if len(commands) != 2 || commands["web"]["status"] != "failed" || commands["web"]["error_message"] != "The agent could not be reached" {
		t.Errorf("commands = %v", commands)
	}
}

func TestPatchRunWithContainersNeedsBothPermissions(t *testing.T) {
	f := newPatchContainerFixture(t)
	body := map[string]any{"host_id": f.linux, "patch_type": "patch_all", "pending_approval": true, "update_containers": true, "remove_old_images": true}
	if code, _ := f.do("POST", "/trigger", "patcher", "", body); code != http.StatusForbidden {
		t.Errorf("a role that may not update containers did: %d", code)
	}
	code, out := f.do("POST", "/trigger", "both", "", body)
	if code != http.StatusOK {
		t.Fatalf("trigger = %d %v", code, out)
	}
	path := "/runs/" + out["patch_run_id"].(string)
	if _, run := f.do("GET", path, "patcher", "", nil); run["update_containers"] != true || run["remove_old_images"] != true {
		t.Errorf("run = %v", run)
	}
	if code, _ := f.do("POST", path+"/approve", "patcher", "", nil); code != http.StatusForbidden {
		t.Errorf("a role that may not update containers approved them: %d", code)
	}
}
