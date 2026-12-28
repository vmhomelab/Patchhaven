package vmsnapshot

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
)

// rollbackFixture has a host whose VM has the snapshot "before".
func rollbackFixture(t *testing.T) (*fixture, string) {
	f := newFixture(t)
	host := f.host("web", "BC:24:11:00:00:01")
	if _, err := f.s.Match(context.Background(), f.d); err != nil {
		t.Fatal(err)
	}
	f.pve.Guests[100].Snapshots = []string{"before", "later"}
	return f, host
}

func (f *fixture) rollBack(host string, start bool) db.VmRollback {
	f.t.Helper()
	rb, err := f.s.RequestRollback(context.Background(), f.d, host, "before", start, "")
	if err != nil {
		f.t.Fatal(err)
	}
	return rb
}

func (f *fixture) advance(rb db.VmRollback, status, message string) {
	f.t.Helper()
	ended, err := f.s.AdvanceRollback(context.Background(), f.d, rb.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	got, err := f.d.Queries.GetVMRollback(context.Background(), rb.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	text := ""
	if got.Message != nil {
		text = *got.Message
	}
	if got.Status != status || ended != got.CompletedAt.Valid || !strings.Contains(text, message) || (message == "") != (text == "") {
		f.t.Fatalf("rollback = %s, %q, ended %v; want %s, %q", got.Status, text, ended, status, message)
	}
}

func (f *fixture) rolledBack(want ...string) {
	f.t.Helper()
	if !slices.Equal(f.pve.Rollbacks, want) {
		f.t.Fatalf("rollbacks = %v, want %v", f.pve.Rollbacks, want)
	}
}

func TestRollback(t *testing.T) {
	f, host := rollbackFixture(t)
	run := f.run(host)
	rb := f.rollBack(host, true)
	if _, err := f.s.RequestRollback(context.Background(), f.d, host, "later", true, ""); !errors.Is(err, ErrRollbackActive) {
		t.Errorf("second rollback: %v", err)
	}
	f.pve.Hold = true
	f.advance(rb, RollbackRollingBack, "")
	f.advance(rb, RollbackRollingBack, "")
	after, err := f.d.Queries.GetPatchRunByID(context.Background(), run.ID)
	if err != nil || after.Status != "failed" || !strings.Contains(*after.ErrorMessage, `rolled back to the snapshot "before"`) {
		t.Errorf("patch run = %s, %v", after.Status, err)
	}
	f.pve.Hold = false
	f.advance(rb, RollbackStarting, "")
	f.advance(rb, RollbackDone, "")
	f.advance(rb, RollbackDone, "")
	f.rolledBack("100 before")
	if f.pve.Guests[100].Off {
		t.Error("the VM is off")
	}
	latest, err := f.s.LatestRollback(context.Background(), f.d, host)
	if err != nil || latest == nil || latest.ID != rb.ID {
		t.Errorf("latest = %+v, %v", latest, err)
	}
	f.now = f.now.Add(25 * time.Hour)
	if latest, err := f.s.LatestRollback(context.Background(), f.d, host); err != nil || latest != nil {
		t.Errorf("a day later = %+v, %v", latest, err)
	}
}

func TestRollbackCanLeaveTheVMOff(t *testing.T) {
	f, host := rollbackFixture(t)
	rb := f.rollBack(host, false)
	f.advance(rb, RollbackRollingBack, "")
	f.advance(rb, RollbackDone, "")
	if !f.pve.Guests[100].Off {
		t.Error("the VM is on")
	}
}

func TestRollbackOnAServerThatCannotStartTheVM(t *testing.T) {
	f, host := rollbackFixture(t)
	f.pve.Old, f.pve.NoStart = true, true
	rb := f.rollBack(host, true)
	f.advance(rb, RollbackRollingBack, "")
	f.advance(rb, RollbackStarting, "")
	f.advance(rb, RollbackStarting, "")
	f.now = f.now.Add(powerOnTimeout + time.Second)
	f.advance(rb, RollbackDone, "did not start. Start it on the server: Proxmox: Forbidden")
	f.rolledBack("100 before")
}

func TestRollbackIsRefused(t *testing.T) {
	f, host := rollbackFixture(t)
	request := func(host, snapshot string) error {
		_, err := f.s.RequestRollback(context.Background(), f.d, host, snapshot, true, "")
		return err
	}
	var unavailable *UnavailableError
	if err := request(host, "gone"); !errors.Is(err, hypervisor.ErrSnapshotNotFound) || !errors.As(err, &unavailable) {
		t.Errorf("unknown snapshot: %v", err)
	}
	if err := request(f.host("other", "BC:24:11:00:00:08"), "before"); !errors.Is(err, errNoVM) {
		t.Errorf("host without a VM: %v", err)
	}
	run := f.run(host)
	f.prepare(run, Waiting, "")
	f.prepare(run, Done, "")
	f.exec(`UPDATE vm_snapshots SET status = 'deleting'`)
	if err := request(host, f.snapshot(run).Name); !errors.Is(err, ErrSnapshotBeingDeleted) {
		t.Errorf("snapshot being deleted: %v", err)
	}
	f.pve.Close()
	if err := request(host, "before"); !errors.As(err, &unavailable) {
		t.Errorf("server is off: %v", err)
	}
	f.rolledBack()
}

func TestRollbackOfAnotherVMNeverBegins(t *testing.T) {
	f, host := rollbackFixture(t)
	rb := f.rollBack(host, true)
	f.pve.Guests[101].Snapshots = []string{"before"}
	f.exec(`UPDATE host_vms SET vm_ref = '101', manual = true WHERE host_id = $1`, host)
	f.advance(rb, RollbackFailed, "assigned to another VM")
	f.rolledBack()
}

func TestRollbackFails(t *testing.T) {
	f, host := rollbackFixture(t)
	f.pve.Fail = "can't rollback, 'before' is not most recent snapshot"
	rb := f.rollBack(host, true)
	f.advance(rb, RollbackRollingBack, "")
	f.advance(rb, RollbackFailed, "not most recent snapshot")
	// It can be tried again.
	f.pve.Fail = ""
	f.advance(f.rollBack(host, true), RollbackRollingBack, "")
}

func TestRollbackWaitsForALockedVMButNotForLong(t *testing.T) {
	f, host := rollbackFixture(t)
	f.pve.Guests[100].Lock = "backup"
	rb := f.rollBack(host, true)
	f.advance(rb, RollbackRollingBack, "")
	f.advance(rb, RollbackQueued, "locked")
	f.pve.Guests[100].Lock = ""
	f.now = f.now.Add(rollbackBeginTimeout - time.Second)
	f.advance(rb, RollbackRollingBack, "")
	f.advance(rb, RollbackStarting, "")
	f.advance(rb, RollbackDone, "")

	f.pve.Guests[100].Lock = "backup"
	rb = f.rollBack(host, true)
	f.advance(rb, RollbackRollingBack, "")
	f.advance(rb, RollbackQueued, "locked")
	f.pve.Guests[100].Lock = ""
	f.now = f.now.Add(rollbackBeginTimeout + time.Second)
	f.advance(rb, RollbackFailed, "could not begin within 5 minutes: The VM is locked")
	f.rolledBack("100 before")
}

func TestRollbackIsNeverStartedTwice(t *testing.T) {
	f, host := rollbackFixture(t)
	rb := f.rollBack(host, true)
	// The server was stopped just when it started the rollback.
	f.exec(`UPDATE vm_rollbacks SET status = 'rolling_back'`)
	f.advance(rb, RollbackRollingBack, "")
	f.now = f.now.Add(rollbackTimeout + time.Second)
	f.advance(rb, RollbackFailed, "Check the VM on the server")
	f.rolledBack()
}

func TestTendCarriesOnWithRollbacks(t *testing.T) {
	f, host := rollbackFixture(t)
	f.rollBack(host, true)
	for range 3 {
		f.tend()
	}
	f.rolledBack("100 before")
	if rb, err := f.s.LatestRollback(context.Background(), f.d, host); err != nil || rb.Status != RollbackDone {
		t.Errorf("rollback = %+v, %v", rb, err)
	}
}
