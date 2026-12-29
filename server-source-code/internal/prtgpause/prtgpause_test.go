package prtgpause

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtg"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtg/prtgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/google/uuid"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

type fakeAgents map[string]bool

func (f fakeAgents) IsConnected(apiID string) bool { return !f[apiID] }

type fixture struct {
	t       *testing.T
	d       *database.DB
	s       *Service
	srv     *prtgtest.Server
	offline fakeAgents
	now     time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Setenv("SESSION_SECRET", "test")
	enc, err := util.NewEncryption()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, d: pgtest.OpenEmpty(t), offline: fakeAgents{}, now: time.Now().UTC().Truncate(time.Millisecond)}
	f.s = New(enc, f.offline, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.s.now = func() time.Time { return f.now }
	f.srv = prtgtest.New(t, map[int64]*prtgtest.Device{
		2001: {Name: "web", Host: "10.0.0.5"}, 2002: {Name: "web (HTTP)", Host: "WEB.lan"}, 2003: {Name: "db", Host: "db"},
	})
	key, err := enc.Encrypt(prtgtest.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Queries.CreatePRTGServer(context.Background(), db.CreatePRTGServerParams{
		ID: "prtg", Name: "PRTG", Url: f.srv.URL, ApiKey: key, CertFingerprint: f.srv.Fingerprint(), MaxPauseMinutes: 240,
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.d.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) host(name, ip string) string {
	f.t.Helper()
	f.exec(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key, boot_time, network_interfaces)
		VALUES ($1, $1, $1, 'ubuntu', '24.04', NOW(), $1, 'key-' || $1, $3, jsonb_build_array(jsonb_build_object('addresses', jsonb_build_array(jsonb_build_object('address', $2::text)))))`,
		name, ip, f.now.Add(-24*time.Hour))
	return name
}

func (f *fixture) run(host string) string {
	f.t.Helper()
	id := uuid.New().String()
	f.exec(`INSERT INTO patch_runs (id, host_id, job_id, patch_type, status, updated_at) VALUES ($1, $2, $1, 'patch_all', 'queued', NOW())`, id, host)
	return id
}

func (f *fixture) setRun(id, status string) {
	f.t.Helper()
	f.exec(`UPDATE patch_runs SET status = $2, completed_at = $3 WHERE id = $1`, id, status, f.now)
}

func (f *fixture) restart(host string, delay time.Duration) string {
	f.t.Helper()
	id := uuid.New().String()
	f.exec(`INSERT INTO host_commands (id, host_id, kind, status, timeout_seconds) VALUES ($1, $2, 'reboot', 'completed', 300)`, id, host)
	f.pause(Work{HostID: host, CommandID: id, RestartAt: f.now.Add(delay)})
	return id
}

func (f *fixture) pause(w Work) {
	f.t.Helper()
	if !f.s.Pause(context.Background(), f.d, w) {
		f.t.Fatal("nothing to pause")
	}
}

// tend lets time pass and tends to the pauses every minute.
func (f *fixture) tend(pass time.Duration) {
	f.t.Helper()
	for end := f.now.Add(pass); ; f.now = f.now.Add(time.Minute) {
		if err := f.s.Tend(context.Background(), f.d); err != nil {
			f.t.Fatal(err)
		}
		if !f.now.Before(end) {
			return
		}
	}
}

func (f *fixture) wantPaused(when string, want ...int64) {
	f.t.Helper()
	var got []int64
	for _, id := range []int64{2001, 2002, 2003} {
		if f.srv.Paused(id) {
			got = append(got, id)
		}
	}
	if !slices.Equal(got, want) {
		f.t.Fatalf("%s: paused %v, want %v", when, got, want)
	}
}

func (f *fixture) pauses(run string) []db.PrtgPause {
	f.t.Helper()
	list, err := f.d.Queries.ListPRTGPausesOfRun(context.Background(), run)
	if err != nil {
		f.t.Fatal(err)
	}
	return list
}

func TestDevicesArePausedWhileAHostIsPatched(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	f.host("db", "10.0.0.6")
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	f.wantPaused("before patching", 2001, 2002)
	if d := f.srv.Devices[2001]; d.Minutes != 240 || d.Message != "Patching by Patchhaven" {
		t.Errorf("device = %+v", d)
	}
	f.setRun(run, "running")
	f.tend(90 * time.Minute)
	f.wantPaused("while patching", 2001, 2002)
	f.setRun(run, "completed")
	f.tend(time.Minute)
	f.wantPaused("just after patching", 2001, 2002)
	f.tend(2 * time.Minute)
	f.wantPaused("after patching")
	list := f.pauses(run)
	if len(list) != 2 || list[0].Status != StatusResumed || list[0].ErrorMessage != nil || !list[0].ResumedAt.Valid {
		t.Errorf("pauses = %+v", list)
	}
	f.tend(5 * time.Minute)
	if len(f.srv.Calls) != 4 {
		t.Errorf("calls = %v", f.srv.Calls)
	}
}

func TestPauseLastsUntilTheContainersAreUpdated(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	f.setRun(run, "completed")
	f.exec(`INSERT INTO host_commands (id, host_id, kind, status, timeout_seconds, started_at, patch_run_id) VALUES ('c', $1, 'docker_update', 'running', 3600, NOW(), $2)`, web, run)
	f.tend(20 * time.Minute)
	f.wantPaused("while a container is updated", 2001, 2002)
	f.exec(`UPDATE host_commands SET started_at = NOW() - INTERVAL '71 minutes'`)
	f.tend(3 * time.Minute)
	f.wantPaused("after the update was lost")
}

func TestPauseLastsUntilTheHostIsBack(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	run := f.run(web)
	f.exec(`UPDATE patch_runs SET reboot_if_needed = true WHERE id = $1`, run)
	f.pause(Work{HostID: web, RunID: run})
	f.setRun(run, "completed")
	f.tend(5 * time.Minute)
	f.wantPaused("until the restart is decided", 2001, 2002)

	f.exec(`UPDATE patch_runs SET reboot_if_needed = false WHERE id = $1`, run)
	f.restart(web, time.Minute)
	f.tend(3 * time.Minute)
	f.offline[web] = true
	f.exec(`UPDATE hosts SET boot_time = $2 WHERE id = $1`, web, f.now)
	f.tend(5 * time.Minute)
	f.wantPaused("while the host is away", 2001, 2002)
	delete(f.offline, web)
	f.tend(3 * time.Minute)
	f.wantPaused("when the host is back")
	if list := f.pauses(run); len(list) != 2 || list[0].Status != StatusResumed || !list[0].RestartAt.Valid {
		t.Errorf("the restart belongs to the pause of the run: %+v", list)
	}
}

func TestHostThatDoesNotComeBackIsMonitoredAgain(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	f.restart(web, 0)
	f.offline[web] = true
	f.tend(29 * time.Minute)
	f.wantPaused("before the limit", 2001, 2002)
	f.tend(2 * time.Minute)
	f.wantPaused("after the limit")
	list, err := f.d.Queries.ListRecentPRTGPauses(context.Background(), 10)
	if err != nil || len(list) != 2 || list[0].ErrorMessage == nil || !strings.EqualFold(*list[0].ErrorMessage, notBackMessage) {
		t.Errorf("pauses = %+v, %v", list, err)
	}
}

func TestRefusedRestartEndsThePause(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	id := f.restart(web, time.Hour)
	if d := f.srv.Devices[2001]; d.Minutes != 240 {
		t.Errorf("device = %+v", d)
	}
	f.exec(`UPDATE host_commands SET status = 'failed' WHERE id = $1`, id)
	f.tend(3 * time.Minute)
	f.wantPaused("after the refusal")
}

func TestNewPauseRightAfterTheLastOne(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	f.setRun(run, "failed")
	f.tend(3 * time.Minute)
	f.wantPaused("after the run")
	// PRTG still shows the device as paused for a moment.
	f.srv.Devices[2001].Minutes = 200
	f.restart(web, 0)
	f.wantPaused("for the restart", 2001, 2002)
	if n := len(f.srv.Calls); n != 6 {
		t.Errorf("calls = %v", f.srv.Calls)
	}
}

func TestDeviceSomebodyPausedStaysPaused(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	f.srv.Devices[2001].Minutes = -1
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	f.setRun(run, "completed")
	f.tend(5 * time.Minute)
	f.wantPaused("after patching", 2001)
	if list := f.pauses(run); len(list) != 2 || list[0].Status != StatusSkipped {
		t.Errorf("pauses = %+v", list)
	}
}

func TestDeviceOfTwoHostsWaitsForBoth(t *testing.T) {
	f := newFixture(t)
	a, b := f.host("a", "10.0.0.7"), f.host("b", "10.0.0.8")
	for _, h := range []string{a, b} {
		if err := f.d.Queries.AddPRTGHostDevice(context.Background(), db.AddPRTGHostDeviceParams{HostID: h, ServerID: "prtg", DeviceID: 2003, DeviceName: "db"}); err != nil {
			t.Fatal(err)
		}
	}
	first, second := f.run(a), f.run(b)
	f.pause(Work{HostID: a, RunID: first})
	f.pause(Work{HostID: b, RunID: second})
	f.setRun(first, "completed")
	f.setRun(second, "running")
	f.tend(5 * time.Minute)
	f.wantPaused("while one is patched", 2003)
	f.setRun(second, "completed")
	f.tend(5 * time.Minute)
	f.wantPaused("after both")
	if !slices.Equal(f.srv.Calls, []string{"pause 2003", "resume 2003"}) {
		t.Errorf("calls = %v", f.srv.Calls)
	}
}

func TestPRTGThatIsAwayStopsNothing(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	f.srv.Down = true
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	if list := f.pauses(run); len(list) != 1 || list[0].Status != StatusFailed || !strings.Contains(*list[0].ErrorMessage, "503") {
		t.Fatalf("pauses = %+v", list)
	}

	f.setRun(run, "completed")
	f.srv.Down = false
	f.now = f.now.Add(2 * time.Minute)
	run = f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	f.setRun(run, "completed")
	f.srv.Down = true
	f.tend(10 * time.Minute)
	if list := f.pauses(run); list[0].Status != StatusActive || !strings.HasPrefix(*list[0].ErrorMessage, "Could not be resumed yet") {
		t.Fatalf("pauses = %+v", list)
	}
	f.srv.Down = false
	f.tend(0)
	f.wantPaused("once PRTG is back")
	if list := f.pauses(run); list[0].Status != StatusResumed || list[0].ErrorMessage != nil {
		t.Errorf("pauses = %+v", list)
	}
}

func (f *fixture) slowList() (finish func()) {
	slow := make(chan struct{})
	f.srv.Mu.Lock()
	defer f.srv.Mu.Unlock()
	f.srv.SlowList = slow
	return sync.OnceFunc(func() { close(slow) })
}

func TestSlowListIsReadInTheBackground(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	finish := f.slowList()
	defer finish()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	devices, problems, err := f.s.AllDevices(ctx, f.d)
	if err != nil || len(devices["prtg"]) != 0 || len(problems) != 1 || !errors.Is(problems[0].Err, ErrLoading) {
		t.Fatalf("while loading: %v, %v, %v", devices, problems, err)
	}
	finish()
	if devices, problems, err = f.s.AllDevices(context.Background(), f.d); err != nil || len(devices["prtg"]) != 3 || len(problems) != 0 {
		t.Fatalf("afterwards: %v, %v, %v", devices, problems, err)
	}

	// A list that is out of date still tells which devices to pause.
	defer f.slowList()()
	f.now = f.now.Add(2 * time.Hour)
	f.pause(Work{HostID: web, RunID: f.run(web)})
	f.wantPaused("with the old list", 2001, 2002)
}

func TestDevicesChosenByHandDoNotNeedTheList(t *testing.T) {
	f := newFixture(t)
	defer f.slowList()()
	a := f.host("a", "10.0.0.7")
	for _, id := range []int64{2003, 2999} {
		if err := f.d.Queries.AddPRTGHostDevice(context.Background(), db.AddPRTGHostDeviceParams{HostID: a, ServerID: "prtg", DeviceID: id, DeviceName: "db"}); err != nil {
			t.Fatal(err)
		}
	}
	run := f.run(a)
	f.pause(Work{HostID: a, RunID: run})
	f.wantPaused("while the list is missing", 2003)
	failed := 0
	for _, p := range f.pauses(run) {
		if p.Status == StatusFailed && p.DeviceID == 2999 && strings.Contains(*p.ErrorMessage, "any more") {
			failed++
		}
	}
	if failed != 1 {
		t.Errorf("the deleted device is not reported: %+v", f.pauses(run))
	}
}

func TestReadOnlyKeyIsReported(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	f.srv.ReadOnly = true
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	if list := f.pauses(run); len(list) != 2 || list[0].Status != StatusFailed || !strings.Contains(*list[0].ErrorMessage, "cannot be used") {
		t.Errorf("pauses = %+v", list)
	}
}

func TestPauseRunsOut(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	f.setRun(run, "running")
	f.tend(4*time.Hour + time.Minute)
	if list := f.pauses(run); list[0].Status != StatusExpired {
		t.Errorf("pauses = %+v", list)
	}
}

func TestDeletedHostIsMonitoredAgain(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	f.pause(Work{HostID: web, RunID: f.run(web)})
	f.exec(`DELETE FROM hosts WHERE id = $1`, web)
	f.tend(3 * time.Minute)
	f.wantPaused("without the host")
}

func TestExcludedHostIsNotPaused(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	if err := f.d.Queries.ExcludePRTGHost(context.Background(), web); err != nil {
		t.Fatal(err)
	}
	run := f.run(web)
	f.pause(Work{HostID: web, RunID: run})
	f.wantPaused("for an excluded host")
	if list := f.pauses(run); len(list) != 0 {
		t.Errorf("pauses = %+v", list)
	}
}

func TestReleaseResumesBeforeAServerIsDeleted(t *testing.T) {
	f := newFixture(t)
	web := f.host("web", "10.0.0.5")
	f.pause(Work{HostID: web, RunID: f.run(web)})
	server, err := f.d.Queries.GetPRTGServer(context.Background(), "prtg")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Release(context.Background(), f.d, server); err != nil {
		t.Fatal(err)
	}
	f.wantPaused("after the release")
}

func TestMatchDevices(t *testing.T) {
	str := func(s string) *string { return &s }
	hosts := []db.ListPRTGHostsRow{
		{ID: "web", FriendlyName: "Webserver", Hostname: str("web.lan"), Ip: str("10.0.0.5")},
		{ID: "db", FriendlyName: "db1", Hostname: str("db1"), NetworkInterfaces: []byte(`[{"addresses":[{"address":"10.0.0.6"},{"address":"127.0.0.1"},{"address":"fe80::1"},{"address":"172.17.0.1"}]}]`)},
		{ID: "docker", FriendlyName: "docker", NetworkInterfaces: []byte(`[{"addresses":[{"address":"2001:db8::7"},{"address":"127.0.0.1"},{"address":"172.17.0.1"}]}]`)},
	}
	for address, want := range map[string]string{
		"10.0.0.5": "web", "web": "web", "WEB.LAN.": "web", "web.other.lan": "", "10.0.0.6": "db", "db1.lan": "db", "2001:DB8:0::7": "docker",
		"127.0.0.1": "", "localhost": "", "": "", "172.17.0.1": "", "10.0.0.50": "", "fe80::1": "",
	} {
		got := ""
		for id := range matchDevices(hosts, []prtg.Device{{ID: 1, Address: address}}) {
			got = id
		}
		if got != want {
			t.Errorf("%q belongs to %q, want %q", address, got, want)
		}
	}
}
