package vmsnapshot

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Statuses of a rollback. It has ended once it is done or failed.
const (
	RollbackQueued      = "queued"
	RollbackRollingBack = "rolling_back"
	RollbackStarting    = "starting"
	RollbackDone        = "done"
	RollbackFailed      = "failed"
)

const (
	// A rollback that could not begin soon is given up: nobody expects it to throw away data
	// hours later, for example once the queue works again.
	rollbackBeginTimeout = 5 * time.Minute
	rollbackTimeout      = 30 * time.Minute
	powerOnTimeout       = 5 * time.Minute
	showRollbackFor      = 24 * time.Hour
)

var (
	// ErrRollbackActive means that the VM of the host is already being rolled back.
	ErrRollbackActive = errors.New("a rollback of this host is already in progress")
	// ErrSnapshotBeingDeleted means that Patchhaven is deleting the snapshot.
	ErrSnapshotBeingDeleted = errors.New("this snapshot is being deleted")
)

// RequestRollback notes that the VM of a host is to be returned to a snapshot. Advance carries
// it out. An UnavailableError says why that is not possible.
func (s *Service) RequestRollback(ctx context.Context, d *database.DB, hostID, snapshotID string, start bool, userID string) (db.VmRollback, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	t, err := s.assigned(ctx, d, hostID)
	if err != nil {
		return db.VmRollback{}, &UnavailableError{err}
	}
	defer t.client.Close()
	list, err := t.client.ListSnapshots(ctx, t.vm.Ref)
	if err != nil {
		return db.VmRollback{}, &UnavailableError{err}
	}
	i := slices.IndexFunc(list, func(snap hypervisor.Snapshot) bool { return snap.ID == snapshotID })
	if i < 0 {
		return db.VmRollback{}, &UnavailableError{hypervisor.ErrSnapshotNotFound}
	}
	own, err := d.Queries.ListExistingVMSnapshotsOfHost(ctx, hostID)
	if err != nil {
		return db.VmRollback{}, err
	}
	for _, o := range own {
		if o.Name == list[i].Name && *o.HypervisorID == t.hypervisorID && o.VmRef == t.vm.Ref && o.Status == StatusDeleting {
			return db.VmRollback{}, ErrSnapshotBeingDeleted
		}
	}
	var requestedBy *string
	if userID != "" {
		requestedBy = &userID
	}
	rb, err := d.Queries.InsertVMRollback(ctx, db.InsertVMRollbackParams{
		ID: uuid.New().String(), HostID: hostID, HypervisorID: t.hypervisorID, VmRef: t.vm.Ref, VmName: t.vm.Name,
		SnapshotRef: list[i].ID, SnapshotName: list[i].Name, StartVm: start, RequestedBy: requestedBy, Now: pgtime.From(s.now()),
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "vm_rollbacks_one_active_per_host" {
		return rb, ErrRollbackActive
	}
	return rb, err
}

// UnavailableError means that a VM or its snapshots could not be reached.
type UnavailableError struct{ err error }

func (e *UnavailableError) Error() string { return *errorText(e.err) }
func (e *UnavailableError) Unwrap() error { return e.err }

// LatestRollback returns the rollback of a host that is in progress or ended lately, or nil.
func (s *Service) LatestRollback(ctx context.Context, d *database.DB, hostID string) (*db.VmRollback, error) {
	rb, err := d.Queries.GetLatestVMRollback(ctx, db.GetLatestVMRollbackParams{HostID: hostID, EndedAfter: pgtime.From(s.now().Add(-showRollbackFor))})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &rb, err
}

// AdvanceRollback does the next step of a rollback and reports whether it has ended. Several
// workers may call it at the same time.
func (s *Service) AdvanceRollback(ctx context.Context, d *database.DB, id string) (ended bool, err error) {
	rb, err := d.Queries.GetVMRollback(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		// Its host was deleted.
		return true, nil
	}
	if err != nil || rb.CompletedAt.Valid {
		return err == nil, err
	}
	old := rb
	age := s.now().Sub(rb.StatusSince.Time)
	stepErr := s.stepRollback(ctx, d, &rb)
	if rb.Status == old.Status && rb.TaskRef == old.TaskRef {
		switch {
		case rb.Status == RollbackQueued && age > rollbackBeginTimeout:
			message := "Nothing was rolled back, because the rollback could not begin within 5 minutes"
			if rb.Message != nil {
				message += ": " + *rb.Message
			}
			s.endRollback(&rb, RollbackFailed, message)
		case rb.Status == RollbackQueued && stepErr != nil:
			// Shown while it is tried again.
			rb.Message = errorText(stepErr)
		case rb.Status == RollbackRollingBack && age > rollbackTimeout:
			s.endRollback(&rb, RollbackFailed, withCause("The rollback did not end within 30 minutes. Check the VM on the server", stepErr))
		case rb.Status == RollbackStarting && age > powerOnTimeout:
			s.endRollback(&rb, RollbackDone, withCause("The VM was rolled back, but it did not start. Start it on the server", stepErr))
		}
	}
	if stepErr != nil {
		s.log.Warn("vm rollback: step failed", "vm", rb.VmName, "snapshot", rb.SnapshotName, "status", rb.Status, "error", stepErr)
	}
	return rb.CompletedAt.Valid, s.saveRollback(ctx, d, old, &rb)
}

func withCause(message string, err error) string {
	if err != nil {
		message += ": " + err.Error()
	}
	return message
}

func (s *Service) setRollback(rb *db.VmRollback, status, task string) {
	if rb.Status != status {
		rb.StatusSince = pgtime.From(s.now())
	}
	rb.Status, rb.TaskRef = status, task
}

func (s *Service) endRollback(rb *db.VmRollback, status, message string) {
	s.setRollback(rb, status, "")
	rb.CompletedAt, rb.Message = pgtime.From(s.now()), nil
	if message != "" {
		rb.Message = errorText(errors.New(message))
	}
	s.log.Info("vm rollback: ended", "vm", rb.VmName, "snapshot", rb.SnapshotName, "status", status, "message", message)
}

// saveRollback saves what has changed. It does nothing when another worker was faster.
func (s *Service) saveRollback(ctx context.Context, d *database.DB, old db.VmRollback, rb *db.VmRollback) error {
	if *rb == old {
		return nil
	}
	// The hypervisor has already done its part, so a cancelled request must not lose it.
	_, err := d.Queries.UpdateVMRollback(context.WithoutCancel(ctx), db.UpdateVMRollbackParams{
		ID: rb.ID, Status: rb.Status, TaskRef: rb.TaskRef, Message: rb.Message, StatusSince: rb.StatusSince, CompletedAt: rb.CompletedAt,
		OldStatus: old.Status, OldTaskRef: old.TaskRef,
	})
	return err
}

// stepRollback returns an error when it makes sense to try the same step again.
func (s *Service) stepRollback(ctx context.Context, d *database.DB, rb *db.VmRollback) error {
	if rb.Status == RollbackQueued {
		if s.now().Sub(rb.CreatedAt.Time) > rollbackBeginTimeout {
			return nil
		}
		return s.beginRollback(ctx, d, rb)
	}
	if rb.Status == RollbackRollingBack && rb.TaskRef == "" {
		// Another worker is starting it, or was interrupted. Starting it again could throw away
		// data a second time.
		return nil
	}
	c, err := s.connectTo(ctx, d, rb.HypervisorID)
	if err != nil {
		return err
	}
	defer c.Close()
	if rb.Status == RollbackRollingBack {
		done, taskErr, err := c.TaskDone(ctx, rb.TaskRef)
		switch {
		case err != nil || !done:
			return err
		case errors.Is(taskErr, hypervisor.ErrBusy):
			requeueRollback(rb, taskErr)
			return taskErr
		case taskErr != nil:
			s.endRollback(rb, RollbackFailed, taskErr.Error())
			return nil
		case !rb.StartVm:
			s.endRollback(rb, RollbackDone, "")
			return nil
		}
		s.setRollback(rb, RollbackStarting, "")
		return nil
	}
	running, err := c.PowerOn(ctx, rb.VmRef)
	if running {
		s.endRollback(rb, RollbackDone, "")
	}
	return err
}

func (s *Service) connectTo(ctx context.Context, d *database.DB, hypervisorID string) (hypervisor.Client, error) {
	h, err := d.Queries.GetHypervisor(ctx, hypervisorID)
	if err != nil {
		return nil, err
	}
	return s.Connect(ctx, h)
}

// requeueRollback tries again later. The time to begin still counts from the request.
func requeueRollback(rb *db.VmRollback, reason error) {
	rb.Status, rb.TaskRef, rb.StatusSince, rb.Message = RollbackQueued, "", rb.CreatedAt, errorText(reason)
}

func (s *Service) beginRollback(ctx context.Context, d *database.DB, rb *db.VmRollback) error {
	// Asked again, because the assignment may have changed since the request.
	t, err := s.assigned(ctx, d, rb.HostID)
	if err != nil {
		return err
	}
	defer t.client.Close()
	if t.hypervisorID != rb.HypervisorID || t.vm.Ref != rb.VmRef {
		s.endRollback(rb, RollbackFailed, "Nothing was rolled back, because the host is now assigned to another VM")
		return nil
	}
	// Saved first, so that it is never started twice.
	queued := *rb
	s.setRollback(rb, RollbackRollingBack, "")
	rb.Message = nil
	n, err := d.Queries.UpdateVMRollback(ctx, db.UpdateVMRollbackParams{
		ID: rb.ID, Status: rb.Status, StatusSince: rb.StatusSince, OldStatus: RollbackQueued,
	})
	if err != nil || n == 0 {
		*rb = queued
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("another worker already looks after this rollback")
	}
	claimed := *rb
	task, err := t.client.StartRollback(ctx, rb.VmRef, rb.SnapshotRef, rb.StartVm)
	var lost *url.Error
	switch {
	case err == nil:
		s.setRollback(rb, RollbackRollingBack, task)
	case errors.Is(err, hypervisor.ErrBusy):
		// A backup is running, for example.
		requeueRollback(rb, err)
	case errors.As(err, &lost):
		s.endRollback(rb, RollbackFailed, "The server did not answer, so check there whether the VM was rolled back: "+err.Error())
	default:
		s.endRollback(rb, RollbackFailed, err.Error())
	}
	if saveErr := s.saveRollback(ctx, d, claimed, rb); saveErr != nil || err != nil {
		return errors.Join(saveErr, err)
	}
	// Whatever ran in the VM is gone, and what still waits would install the updates again.
	return d.Queries.FailPatchRunsOfHost(context.WithoutCancel(ctx), db.FailPatchRunsOfHostParams{
		HostID: rb.HostID, ErrorMessage: fmt.Sprintf("Ended, because the VM was rolled back to the snapshot %q", rb.SnapshotName),
	})
}

// tendRollbacks carries on with rollbacks that no task looks after any more.
func (s *Service) tendRollbacks(ctx context.Context, d *database.DB) error {
	active, err := d.Queries.ListActiveVMRollbacks(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, rb := range active {
		_, err := s.AdvanceRollback(ctx, d, rb.ID)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
