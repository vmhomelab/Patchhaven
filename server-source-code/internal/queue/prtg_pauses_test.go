package queue

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtg/prtgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtgpause"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

func TestSensorsPauseForRunsAndTheirRestart(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test")
	f := newScheduleFixture(t)
	ctx := context.Background()
	enc, err := util.NewEncryption()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := enc.Encrypt(prtgtest.APIKey)
	host := f.host("ubuntu", "apt", "2.2.7")
	srv := prtgtest.New(t, map[int64]*prtgtest.Device{1: {Name: "web", Host: host}})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	prtg := prtgpause.New(enc, f.agents, log)
	h := NewRunPatchHandler(nil, store.NewPatchRunsStore(f.d), nil, f.queue, log, f.d, nil, nil, prtg)
	f.h.prtg = prtg
	f.schedule(func(p *db.CreatePatchScheduleParams) { p.HostIds, p.RebootIfNeeded = []string{host}, true })
	f.tick()
	p := f.queue.payloads[0]

	if proceed, err := h.pauseMonitoring(ctx, p); !proceed || err != nil {
		t.Fatalf("without a server: %v, %v", proceed, err)
	}
	if _, err := f.d.Queries.CreatePRTGServer(ctx, db.CreatePRTGServerParams{ID: "s", Name: "s", Url: srv.URL, ApiKey: key, CertFingerprint: srv.Fingerprint(), MaxPauseMinutes: 60}); err != nil {
		t.Fatal(err)
	}
	if proceed, err := h.pauseMonitoring(ctx, p); !proceed || err != nil || !srv.Paused(1) {
		t.Fatalf("pause: %v, %v", proceed, err)
	}
	f.exec(`UPDATE patch_runs SET status = 'cancelled' WHERE id = $1`, p.PatchRunID)
	if proceed, err := h.pauseMonitoring(ctx, p); proceed || err != nil {
		t.Errorf("a stopped run went on: %v, %v", proceed, err)
	}

	f.exec(`UPDATE patch_runs SET status = 'completed', completed_at = '2027-01-10 02:00', created_at = '2027-01-10 02:00', reboot_required = true WHERE id = $1`, p.PatchRunID)
	f.now = f.now.Add(scheduleRebootSettle * 2)
	f.tick()
	pauses, err := f.d.Queries.ListPRTGPausesOfRun(ctx, p.PatchRunID)
	if err != nil || len(pauses) != 1 || pauses[0].CommandID == nil || !pauses[0].RestartAt.Valid {
		t.Errorf("the pause does not cover the restart: %+v, %v", pauses, err)
	}
}
