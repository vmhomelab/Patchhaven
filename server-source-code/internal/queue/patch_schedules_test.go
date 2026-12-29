package queue

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtgpause"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

type fakeMessenger struct {
	offline map[string]bool
	sent    []string
}

func (f *fakeMessenger) IsConnected(apiID string) bool { return !f.offline[apiID] }
func (f *fakeMessenger) SendJSON(apiID string, _ any) error {
	f.sent = append(f.sent, apiID)
	return nil
}

type fakeQueue struct {
	payloads []RunPatchPayload
	err      error
}

func (f *fakeQueue) Enqueue(task *asynq.Task, _ ...asynq.Option) (*asynq.TaskInfo, error) {
	if f.err != nil {
		return nil, f.err
	}
	var p RunPatchPayload
	if err := json.Unmarshal(task.Payload(), &p); err != nil {
		return nil, err
	}
	f.payloads = append(f.payloads, p)
	return nil, nil
}

type scheduleFixture struct {
	t      *testing.T
	d      *database.DB
	agents *fakeMessenger
	queue  *fakeQueue
	h      *PatchSchedulesHandler
	now    time.Time
	tz     string
}

func newScheduleFixture(t *testing.T) *scheduleFixture {
	f := &scheduleFixture{t: t, d: pgtest.OpenEmpty(t), agents: &fakeMessenger{offline: map[string]bool{}}, queue: &fakeQueue{}, tz: "Europe/Berlin"}
	f.now = time.Date(2027, 1, 10, 2, 0, 30, 0, time.UTC) // Sunday 03:00:30 in Berlin
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.h = NewPatchSchedulesHandler(f.agents, f.d, nil, f.queue, func(*string) string { return f.tz }, prtgpause.New(nil, f.agents, log), log)
	f.h.now = func() time.Time { return f.now }
	f.exec(`INSERT INTO settings (id, updated_at) SELECT 'test', NOW() WHERE NOT EXISTS (SELECT 1 FROM settings)`)
	return f
}

func (f *scheduleFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.d.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *scheduleFixture) host(os, packageManager, agentVersion string) string {
	f.t.Helper()
	id := uuid.New().String()
	f.exec(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, package_manager, agent_version) VALUES ($1, $1, $2, '1', NOW(), $1, 'key-' || $1, $3, $4)`, id, os, packageManager, agentVersion)
	return id
}

func (f *scheduleFixture) update(host, name string, security bool, guid *string) {
	f.t.Helper()
	id := uuid.New().String()
	f.exec(`INSERT INTO packages (id, name, updated_at) VALUES ($1, $2, NOW())`, id, name)
	f.exec(`INSERT INTO host_packages (id, host_id, package_id, current_version, needs_update, is_security_update, wua_guid) VALUES ($1, $2, $1, '1', true, $3, $4)`, id, host, security, guid)
}

func (f *scheduleFixture) schedule(change func(*db.CreatePatchScheduleParams)) string {
	f.t.Helper()
	p := db.CreatePatchScheduleParams{
		ID: uuid.New().String(), Name: "Sunday", Enabled: true, CronExpr: "0 3 * * 0", Timezone: f.tz, HostIds: []string{}, HostGroupIds: []string{},
		IncludeApps: true, StartWindowMinutes: 120, NextRunAt: pgtime.From(f.now.Truncate(time.Minute)),
	}
	change(&p)
	if _, err := f.d.Queries.CreatePatchSchedule(context.Background(), p); err != nil {
		f.t.Fatal(err)
	}
	return p.ID
}

func (f *scheduleFixture) tick() {
	f.t.Helper()
	if err := f.h.ProcessTask(context.Background(), nil); err != nil {
		f.t.Fatal(err)
	}
}

func (f *scheduleFixture) state(id string) (db.PatchSchedule, PatchScheduleResult) {
	f.t.Helper()
	s, err := f.d.Queries.GetPatchSchedule(context.Background(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	var r PatchScheduleResult
	if len(s.LastResult) > 0 {
		if err := json.Unmarshal(s.LastResult, &r); err != nil {
			f.t.Fatal(err)
		}
	}
	return s, r
}

// history returns the runs of a host as status, packages and message.
func (f *scheduleFixture) history(host string) []string {
	f.t.Helper()
	runs, _, err := store.NewPatchRunsStore(f.d).List(context.Background(), host, "", "", "", "", 10, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, r := range runs {
		if r.ScheduleName == nil {
			continue
		}
		message := r.ShellOutput
		if r.ErrorMessage != nil {
			message = *r.ErrorMessage
		}
		out = append(out, strings.TrimSpace(strings.Join([]string{r.Status, r.PatchType, message}, "|")))
	}
	return out
}

func (f *scheduleFixture) run(host string) db.PatchRun {
	f.t.Helper()
	for _, p := range f.queue.payloads {
		if p.HostID == host {
			r, err := f.d.Queries.GetPatchRunByIDSimple(context.Background(), p.PatchRunID)
			if err != nil {
				f.t.Fatal(err)
			}
			return r
		}
	}
	f.t.Fatalf("no run for host %s", host)
	return db.PatchRun{}
}

func TestPatchScheduleStartsOnceForEveryTarget(t *testing.T) {
	f := newScheduleFixture(t)
	direct, member, outsider := f.host("Ubuntu", "apt", "2.2.0"), f.host("Windows Server 2022", "", "2.2.0"), f.host("Debian", "apt", "2.2.0")
	busy, old := f.host("Ubuntu", "apt", "2.2.0"), f.host("Windows 11", "", "2.1.0")
	f.exec(`INSERT INTO host_groups (id, name, updated_at) VALUES ('g', 'g', NOW())`)
	for _, h := range []string{direct, member} {
		f.exec(`INSERT INTO host_group_memberships (id, host_id, host_group_id) VALUES ($1, $1, 'g')`, h)
	}
	if _, err := store.NewPatchRunsStore(f.d).CreateRun(context.Background(), "", busy, "j", "patch_all", nil, nil, nil, false, nil, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	id := f.schedule(func(p *db.CreatePatchScheduleParams) {
		p.HostIds, p.HostGroupIds, p.IncludeApps, p.RebootIfNeeded = []string{direct, busy, old}, []string{"g"}, false, true
	})
	off := f.schedule(func(p *db.CreatePatchScheduleParams) { p.HostIds, p.Enabled = []string{outsider}, false })

	f.tick()
	f.tick()
	if len(f.queue.payloads) != 2 {
		t.Fatalf("queued = %+v", f.queue.payloads)
	}
	linux, windows := f.run(direct), f.run(member)
	if linux.PatchType != "patch_all" || linux.Status != "queued" || !linux.RebootIfNeeded || linux.ScheduleName == nil || *linux.ScheduleName != "Sunday" || linux.WindowsIncludeApps != nil {
		t.Errorf("linux run = %+v", linux)
	}
	if want := f.now.Truncate(time.Minute).Add(2 * time.Hour); !linux.StartBefore.Time.Equal(want) {
		t.Errorf("start before = %s, want %s", linux.StartBefore.Time, want)
	}
	if windows.WindowsIncludeUpdates == nil || !*windows.WindowsIncludeUpdates || windows.WindowsIncludeApps == nil || *windows.WindowsIncludeApps {
		t.Errorf("windows run = %+v", windows)
	}
	s, r := f.state(id)
	if r.Started != 2 || len(r.Skipped) != 2 || r.Missed {
		t.Errorf("result = %+v", r)
	}
	if want := time.Date(2027, 1, 17, 2, 0, 0, 0, time.UTC); !s.NextRunAt.Time.Equal(want) {
		t.Errorf("next run = %s, want %s", s.NextRunAt.Time, want)
	}
	if s, _ := f.state(off); s.LastRunAt.Valid {
		t.Error("a schedule that is switched off ran")
	}
}

func TestPatchScheduleSecurityOnly(t *testing.T) {
	f := newScheduleFixture(t)
	linux, clean, arch, windows := f.host("Ubuntu", "apt", "2.2.0"), f.host("Ubuntu", "apt", "2.2.0"), f.host("Arch Linux", "pacman", "2.2.0"), f.host("Windows Server 2022", "", "2.2.0")
	f.update(linux, "openssl", true, nil)
	f.update(linux, "vim", false, nil)
	f.update(clean, "nano", false, nil)
	guid := "0F1E2D3C-AAAA-4BBB-8CCC-1234567890AB"
	f.update(windows, "Cumulative Update", true, &guid)
	id := f.schedule(func(p *db.CreatePatchScheduleParams) {
		p.HostIds, p.SecurityOnly = []string{linux, clean, arch, windows}, true
	})
	f.tick()
	if r := f.run(linux); r.PatchType != "patch_package" || string(r.PackageNames) != `["openssl"]` {
		t.Errorf("linux run = %s %s", r.PatchType, r.PackageNames)
	}
	items, err := store.NewPatchRunsStore(f.d).ListPendingItems(context.Background(), f.run(windows).ID)
	if err != nil || len(items) != 1 || items[0].Identifier != strings.ToLower(guid) || items[0].Kind != store.PatchItemKindWUA {
		t.Errorf("windows items = %+v, %v", items, err)
	}
	_, r := f.state(id)
	if r.Started != 2 || r.UpToDate != 1 || len(r.Skipped) != 1 || r.Skipped[0].HostID != arch {
		t.Fatalf("result = %+v", r)
	}
	if h := f.history(clean); len(h) != 1 || h[0] != "completed|patch_package|"+strings.TrimSpace(nothingToInstallMessage) {
		t.Errorf("history of the host without updates = %q", h)
	}
	if h := f.history(arch); len(h) != 1 || h[0] != "cancelled|patch_package|"+r.Skipped[0].Reason {
		t.Errorf("history of the skipped host = %q", h)
	}
	if h := f.history(linux); len(h) != 1 {
		t.Errorf("history of the patched host = %q", h)
	}
}

func TestPatchScheduleMissedAndTimezone(t *testing.T) {
	f := newScheduleFixture(t)
	host := f.host("Ubuntu", "apt", "2.2.0")
	missed := f.schedule(func(p *db.CreatePatchScheduleParams) {
		p.HostIds, p.NextRunAt = []string{host}, pgtime.From(f.now.Add(-3*time.Hour))
	})
	later := f.schedule(func(p *db.CreatePatchScheduleParams) {
		p.HostIds, p.NextRunAt, p.Timezone = []string{host}, pgtime.From(f.now.Add(time.Hour)), "UTC"
	})
	f.tick()
	if _, r := f.state(missed); !r.Missed || len(f.queue.payloads) != 0 {
		t.Errorf("missed schedule: %+v, queued %d", r, len(f.queue.payloads))
	}
	if s, _ := f.state(later); s.Timezone != "Europe/Berlin" || !s.NextRunAt.Time.Equal(time.Date(2027, 1, 17, 2, 0, 0, 0, time.UTC)) {
		t.Errorf("after the timezone changed: %s %s", s.Timezone, s.NextRunAt.Time)
	}
}

func TestPatchScheduleQueueFailureFreesTheHost(t *testing.T) {
	f := newScheduleFixture(t)
	host := f.host("Ubuntu", "apt", "2.2.0")
	f.queue.err = errors.New("redis is gone")
	id := f.schedule(func(p *db.CreatePatchScheduleParams) { p.HostIds = []string{host} })
	f.tick()
	if _, r := f.state(id); r.Started != 0 || len(r.Skipped) != 1 {
		t.Errorf("result = %+v", r)
	}
	if active, err := f.d.Queries.HostHasActivePatchRun(context.Background(), host); err != nil || active {
		t.Errorf("the host is still blocked: %v, %v", active, err)
	}
	if h := f.history(host); len(h) != 1 || !strings.HasPrefix(h[0], "cancelled|patch_all|The run could not be started") {
		t.Errorf("history = %q", h)
	}
}

func TestPatchScheduleRestartsHosts(t *testing.T) {
	f := newScheduleFixture(t)
	// add creates a finished run and returns its host.
	add := func(status string, needsReboot, awaitingReport, optedIn bool, age time.Duration) string {
		host := f.host("Ubuntu", "apt", "2.2.0")
		f.exec(`INSERT INTO patch_runs (id, host_id, job_id, patch_type, status, created_at, updated_at, completed_at, reboot_if_needed) VALUES ($1, $1, 'j', 'patch_all', $2, $3, $3, $4, $5)`,
			host, status, f.now.Add(-age), f.now.Add(-5*time.Minute), optedIn)
		f.exec(`UPDATE hosts SET needs_reboot = $2 WHERE id = $1`, host, needsReboot)
		if awaitingReport {
			f.exec(`UPDATE hosts SET awaiting_post_patch_report_run_id = $1 WHERE id = $1`, host)
		}
		return host
	}
	due := add("completed", true, false, true, time.Hour)
	add("completed", false, false, true, time.Hour)
	add("failed", true, false, true, time.Hour)
	add("completed", true, false, false, time.Hour)
	add("completed", true, false, true, 7*time.Hour)
	waiting := add("completed", true, true, true, time.Hour)
	offline := add("completed", true, false, true, time.Hour)
	f.agents.offline[offline] = true

	f.tick()
	f.tick()
	if len(f.agents.sent) != 1 || f.agents.sent[0] != due {
		t.Fatalf("restarted %v, want only %s", f.agents.sent, due)
	}
	commands, err := store.NewHostCommandsStore(f.d).List(context.Background(), due, "", 10)
	if err != nil || len(commands) != 1 || commands[0].Kind != store.HostCommandReboot {
		t.Errorf("commands = %+v, %v", commands, err)
	}

	f.agents.offline[offline] = false
	f.exec(`UPDATE hosts SET awaiting_post_patch_report_run_id = NULL WHERE id = $1`, waiting)
	f.tick()
	if len(f.agents.sent) != 3 {
		t.Errorf("restarted %v after the report arrived and the host came back", f.agents.sent)
	}
}

func (f *scheduleFixture) container(host, name string) {
	f.t.Helper()
	f.exec(`INSERT INTO docker_containers (id, host_id, container_id, name, image_name, status, created_at, updated_at, image_stale) VALUES ($1, $2, $1, $3, 'nginx', 'running', NOW(), NOW(), true)`, uuid.New().String(), host, name)
}

func TestPatchScheduleUpdatesContainers(t *testing.T) {
	f := newScheduleFixture(t)
	patched, idle, away, clean := f.host("Ubuntu", "apt", "2.2.0"), f.host("Ubuntu", "apt", "2.2.0"), f.host("Ubuntu", "apt", "2.2.0"), f.host("Ubuntu", "apt", "2.2.0")
	f.update(patched, "openssl", true, nil)
	f.container(patched, "web")
	f.container(idle, "web")
	f.container(away, "web")
	f.agents.offline[away] = true
	id := f.schedule(func(p *db.CreatePatchScheduleParams) {
		p.HostIds, p.SecurityOnly, p.UpdateContainers, p.RemoveOldImages = []string{patched, idle, away, clean}, true, true, true
	})
	f.tick()
	// The containers of a host with packages to install wait for the end of its run.
	if r := f.run(patched); !r.UpdateContainers || !r.RemoveOldImages {
		t.Errorf("run = %+v", r)
	}
	if len(f.agents.sent) != 1 || f.agents.sent[0] != idle {
		t.Fatalf("sent = %v, want only %s", f.agents.sent, idle)
	}
	_, r := f.state(id)
	if r.Started != 2 || r.UpToDate != 1 || len(r.Skipped) != 1 || r.Skipped[0].HostID != away {
		t.Errorf("result = %+v", r)
	}
	commands, err := store.NewHostCommandsStore(f.d).List(context.Background(), idle, "", 10)
	if err != nil || len(commands) != 1 || commands[0].Kind != store.HostCommandDockerUpdate {
		t.Fatalf("commands = %+v, %v", commands, err)
	}
	runs, _, err := store.NewPatchRunsStore(f.d).List(context.Background(), idle, "", "", "", "", 10, 0)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	if of, err := store.NewHostCommandsStore(f.d).List(context.Background(), "", runs[0].ID, 10); err != nil || len(of) != 1 {
		t.Errorf("updates of the run = %+v, %v", of, err)
	}
}

func TestPatchScheduleRestartWaitsForContainers(t *testing.T) {
	f := newScheduleFixture(t)
	host := f.host("Ubuntu", "apt", "2.2.0")
	f.exec(`INSERT INTO patch_runs (id, host_id, job_id, patch_type, status, created_at, updated_at, completed_at, reboot_if_needed) VALUES ($1, $1, 'j', 'patch_all', 'completed', $2, $2, $2, true)`, host, f.now.Add(-5*time.Minute))
	f.exec(`UPDATE hosts SET needs_reboot = true WHERE id = $1`, host)
	id, err := store.NewHostCommandsStore(f.d).Create(context.Background(), host, store.NewHostCommand{Kind: store.HostCommandDockerUpdate, ContainerName: "web", TimeoutSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	f.tick()
	f.exec(`UPDATE host_commands SET status = 'running', started_at = NOW() WHERE id = $1`, id)
	f.tick()
	if len(f.agents.sent) != 0 {
		t.Fatal("the host was restarted while a container was being updated")
	}
	f.exec(`UPDATE host_commands SET status = 'failed' WHERE id = $1`, id)
	f.tick()
	if len(f.agents.sent) != 1 {
		t.Error("the host was not restarted after the container update")
	}
}

func TestExpireScheduleRun(t *testing.T) {
	f := newScheduleFixture(t)
	runs := store.NewPatchRunsStore(f.d)
	h := &RunPatchHandler{patchRuns: runs, log: f.h.log}
	for _, tc := range []struct {
		name        string
		startBefore *time.Time
		want        bool
	}{
		{"window passed", ptrTime(time.Now().Add(-time.Minute)), true},
		{"window open", ptrTime(time.Now().Add(time.Minute)), false},
		{"started by hand", nil, false},
	} {
		id, err := runs.CreateRun(context.Background(), "", f.host("Ubuntu", "apt", "2.2.0"), "j", "patch_all", nil, nil, nil, false, nil, nil, nil, nil, &store.CreateRunOpts{StartBefore: tc.startBefore})
		if err != nil {
			t.Fatal(err)
		}
		expired, err := h.expireScheduleRun(context.Background(), RunPatchPayload{PatchRunID: id})
		run, getErr := runs.GetByID(context.Background(), id)
		if err != nil || getErr != nil || expired != tc.want || (run.Status == "cancelled") != tc.want {
			t.Errorf("%s: expired = %v, status = %s, %v", tc.name, expired, run.Status, err)
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestPatchScheduleWithScripts(t *testing.T) {
	f := newScheduleFixture(t)
	linux, windows := f.host("Ubuntu", "apt", "2.2.0"), f.host("Windows Server 2022", "", "2.2.0")
	f.exec(`INSERT INTO patch_script_sets (id, name, unix_before, unix_after, timeout_seconds) VALUES ('s', 'Backup', 'backup', 'check', 7200)`)
	set := "s"
	f.schedule(func(p *db.CreatePatchScheduleParams) { p.HostIds, p.ScriptSetID = []string{linux, windows}, &set })
	f.tick()
	runs := store.NewPatchRunsStore(f.d)
	scripts, err := runs.ListScripts(context.Background(), f.run(linux).ID)
	if err != nil || len(scripts) != 2 || scripts[0].Script != "backup" || scripts[1].Script != "check" || scripts[0].TimeoutSeconds != 7200 {
		t.Errorf("scripts of the linux run = %+v, %v", scripts, err)
	}
	if has, err := runs.HasScripts(context.Background(), f.run(windows).ID); err != nil || has {
		t.Errorf("the windows run has scripts: %v, %v", has, err)
	}
}

func TestPatchRunCleanupWithScripts(t *testing.T) {
	f := newScheduleFixture(t)
	runs := store.NewPatchRunsStore(f.d)
	// add creates a run that last gave a sign of life 40 minutes ago.
	add := func(claimed bool, scriptStarted string) string {
		id, err := runs.CreateRun(context.Background(), "", f.host("Ubuntu", "apt", "2.2.0"), "j", "patch_all", nil, nil, nil, false, nil, nil, nil, nil,
			&store.CreateRunOpts{Scripts: &store.PatchRunScripts{SetName: "Backup", Before: "backup", TimeoutSeconds: 7200}})
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`UPDATE patch_runs SET status = 'running', updated_at = NOW() - INTERVAL '40 minutes' WHERE id = $1`, id)
		if claimed {
			f.exec(`UPDATE patch_run_scripts SET claimed_at = NOW(), status = 'running', started_at = NOW() - $2::text::interval WHERE patch_run_id = $1`, id, scriptStarted)
		}
		return id
	}
	backup, lost, oldAgent := add(true, "40 minutes"), add(true, "3 hours"), add(false, "")
	h := NewPatchRunCleanupHandler(f.d, nil, f.h.log, func() int { return 30 })
	if err := h.cleanupDB(context.Background(), f.d, 30, ""); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{backup: "running", lost: "timed_out", oldAgent: "failed"} {
		run, err := runs.GetByID(context.Background(), id)
		if err != nil || run.Status != want {
			t.Errorf("status = %s, want %s (%v)", run.Status, want, err)
		}
	}
}
