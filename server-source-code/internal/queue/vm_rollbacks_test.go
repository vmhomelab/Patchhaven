package queue

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/agentregistry"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor/proxmoxtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtgpause"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vmsnapshot"
	"github.com/hibiken/asynq"
)

func TestRollbackIsCarriedOutWhileNothingIsPatched(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test")
	f := newScheduleFixture(t)
	ctx := context.Background()
	enc, err := util.NewEncryption()
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := enc.Encrypt(proxmoxtest.Secret)
	pve := proxmoxtest.New(t, map[int]*proxmoxtest.Guest{100: {Node: "pve", Type: "qemu", Name: "web", Snapshots: []string{"before"}}})
	if _, err := f.d.Queries.CreateHypervisor(ctx, db.CreateHypervisorParams{
		ID: "h", Name: "h", Kind: "proxmox", Url: pve.URL, Username: proxmoxtest.TokenID, Secret: secret, CertFingerprint: pve.Fingerprint(),
	}); err != nil {
		t.Fatal(err)
	}
	host := f.host("ubuntu", "apt", "2.2.7")
	if err := f.d.Queries.SetHostVM(ctx, db.SetHostVMParams{HostID: host, HypervisorID: "h", VmRef: "100", VmName: "web"}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	snapshots := vmsnapshot.New(enc, log)
	rb, err := snapshots.RequestRollback(ctx, f.d, host, "before", true, "")
	if err != nil {
		t.Fatal(err)
	}

	run := RunPatchPayload{HostID: host, ApiID: "agent", PatchRunID: "run", PatchType: "patch_all"}
	f.exec(`INSERT INTO patch_runs (id, host_id, job_id, patch_type, status, updated_at) VALUES ('run', $1, 'run', 'patch_all', 'queued', NOW())`, host)
	registry := agentregistry.New()
	registry.Register(run.ApiID, true, "")
	payload, _ := json.Marshal(run)
	patch := NewRunPatchHandler(registry, store.NewPatchRunsStore(f.d), nil, f.queue, log, f.d, snapshots, nil, prtgpause.New(enc, registry, log))
	if err := patch.ProcessTask(ctx, asynq.NewTask(TypeRunPatch, payload)); err != nil {
		t.Fatal(err)
	}
	if len(f.queue.payloads) != 1 || f.queue.payloads[0].PatchRunID != "run" {
		t.Fatalf("the run does not wait: %v", f.queue.payloads)
	}

	f.queue.payloads = nil
	h := NewVMRollbackHandler(f.d, nil, f.queue, snapshots, log)
	task, err := NewVMRollbackTask(VMRollbackPayload{RollbackID: rb.ID})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := h.ProcessTask(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.queue.payloads) != 2 || len(pve.Rollbacks) != 1 {
		t.Errorf("queued again %d times, rollbacks = %v", len(f.queue.payloads), pve.Rollbacks)
	}
	if got, err := f.d.Queries.GetVMRollback(ctx, rb.ID); err != nil || got.Status != vmsnapshot.RollbackDone {
		t.Errorf("rollback = %+v, %v", got, err)
	}
}
