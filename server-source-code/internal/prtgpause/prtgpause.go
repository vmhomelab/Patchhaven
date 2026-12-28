// Package prtgpause pauses the devices of a host in PRTG while the host is patched or
// restarted, and resumes them afterwards.
package prtgpause

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtg"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Statuses of a pause.
const (
	StatusActive  = "active"
	StatusResumed = "resumed"
	StatusExpired = "expired" // PRTG ended the pause itself
	StatusFailed  = "failed"
	StatusSkipped = "skipped" // somebody else had paused the device
)

// Limits for how long PRTG waits before it resumes a device by itself.
const (
	MinPauseMinutes     = 60
	MaxPauseMinutes     = 24 * 60
	DefaultPauseMinutes = 4 * 60
)

const (
	pauseTimeout = 20 * time.Second // patching waits this long at most
	listTimeout  = 10 * time.Second
	listMaxAge   = time.Minute

	// settle is how long services get to come back before sensors look at them again.
	settle = 2 * time.Minute
	// restartLimit is when a host that has not come back is worth an alarm.
	restartLimit = 30 * time.Minute
	// restartGrace replaces the look at the boot time for hosts that do not report one.
	restartGrace = 5 * time.Minute
	// restartWait is how long a run may take to decide on its restart.
	restartWait = 15 * time.Minute
	// dispatchWait is how long a run may stay queued after its pause.
	dispatchWait = 5 * time.Minute
	// PRTG may still show a device as paused for a moment after it was resumed.
	statusLag = 5 * time.Minute

	bootTimeJitter = time.Minute
	keepHistory    = 90 * 24 * time.Hour
	maxErrorLength = 500
)

const (
	notRestartedMessage = "the host had not restarted after 30 minutes, so its sensors were resumed"
	notBackMessage      = "the host did not come back within 30 minutes after its restart, so its sensors were resumed"
	expiredMessage      = "PRTG resumed the device by itself, because the longest pause was over"
	skippedMessage      = "somebody had already paused the device, so Patchhaven leaves it as it is"
)

// Client is what the service needs from PRTG.
type Client interface {
	Devices(ctx context.Context) ([]prtg.Device, error)
	Pause(ctx context.Context, device int64, duration time.Duration, message string) error
	Resume(ctx context.Context, device int64) error
	Close()
}

type agents interface {
	IsConnected(apiID string) bool
}

type listing struct {
	at      time.Time
	devices []prtg.Device
	err     error
}

// Service pauses and resumes devices.
type Service struct {
	// Dial creates a client. Tests replace it.
	Dial func(prtg.Config) (Client, error)

	enc    *util.Encryption
	agents agents
	log    *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	listings map[string]*listing
}

// New creates the service.
func New(enc *util.Encryption, agents agents, log *slog.Logger) *Service {
	return &Service{
		enc: enc, agents: agents, log: log, now: time.Now, listings: map[string]*listing{},
		Dial: func(cfg prtg.Config) (Client, error) { return prtg.New(cfg) },
	}
}

// locks keeps a pause and the end of another from overtaking each other on the same device. It
// is shared, because the API and the queue each have a service.
var locks sync.Map

func lock(name string) (unlock func()) {
	m, _ := locks.LoadOrStore(name, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func deviceLock(serverID string, deviceID int64) func() {
	return lock(fmt.Sprintf("%s/%d", serverID, deviceID))
}

func (s *Service) connect(server db.PrtgServer) (Client, error) {
	if s.enc == nil {
		return nil, errors.New("the server has no key to decrypt the API key")
	}
	key, err := s.enc.Decrypt(server.ApiKey)
	if err != nil || key == "" {
		return nil, errors.New("the API key could not be decrypted. Enter it again")
	}
	return s.Dial(prtg.Config{URL: server.Url, APIKey: key, Fingerprint: server.CertFingerprint})
}

// Check signs in to a server and lists its devices.
func (s *Service) Check(ctx context.Context, server db.PrtgServer) ([]prtg.Device, error) {
	c, err := s.connect(server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.Devices(ctx)
}

// devices lists the devices of a server. The hosts of a schedule all start at once, so the
// answer is shared for a short time, also when the server is away.
func (s *Service) devices(ctx context.Context, server db.PrtgServer, fresh bool) ([]prtg.Device, error) {
	key := server.ID + server.UpdatedAt.Time.String()
	defer lock("list/" + key)()
	s.mu.Lock()
	l := s.listings[key]
	s.mu.Unlock()
	if l != nil && !fresh && s.now().Sub(l.at) < listMaxAge {
		return l.devices, l.err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), listTimeout)
	defer cancel()
	l = &listing{at: s.now()}
	l.devices, l.err = s.Check(ctx, server)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, old := range s.listings {
		if s.now().Sub(old.at) > listMaxAge {
			delete(s.listings, k)
		}
	}
	s.listings[key] = l
	return l.devices, l.err
}

// HostDevice is a device that is paused for a host.
type HostDevice struct {
	ServerID string
	prtg.Device
	// Missing is set when the device was chosen by hand and PRTG does not have it any more.
	Missing bool
}

// Host says which devices are paused for a host.
type Host struct {
	db.ListPRTGHostsRow
	// Manual is set when a user has chosen the devices.
	Manual  bool
	Devices []HostDevice
}

// Problem says why a server could not be asked.
type Problem struct {
	Server db.PrtgServer
	Err    error
}

// Hosts lists all hosts with their devices.
func (s *Service) Hosts(ctx context.Context, d *database.DB, fresh bool) ([]Host, []Problem, error) {
	servers, err := d.Queries.ListPRTGServers(ctx)
	if err != nil {
		return nil, nil, err
	}
	return s.hosts(ctx, d, servers, fresh)
}

func (s *Service) hosts(ctx context.Context, d *database.DB, servers []db.PrtgServer, fresh bool) ([]Host, []Problem, error) {
	rows, err := d.Queries.ListPRTGHosts(ctx)
	if err != nil {
		return nil, nil, err
	}
	chosen, err := d.Queries.ListPRTGHostDevices(ctx)
	if err != nil {
		return nil, nil, err
	}
	hosts := make([]Host, len(rows))
	index := map[string]*Host{}
	for i, row := range rows {
		hosts[i].ListPRTGHostsRow = row
		index[row.ID] = &hosts[i]
	}
	for _, c := range chosen {
		if h := index[c.HostID]; h != nil {
			h.Manual = true
		}
	}
	var problems []Problem
	for _, server := range servers {
		devices, err := s.devices(ctx, server, fresh)
		if err != nil {
			problems = append(problems, Problem{server, err})
		}
		byID := map[int64]prtg.Device{}
		for _, device := range devices {
			byID[device.ID] = device
		}
		for _, c := range chosen {
			h := index[c.HostID]
			if h == nil || c.ServerID != server.ID {
				continue
			}
			device, ok := byID[c.DeviceID]
			if !ok {
				device = prtg.Device{ID: c.DeviceID, Name: c.DeviceName}
			}
			h.Devices = append(h.Devices, HostDevice{ServerID: server.ID, Device: device, Missing: !ok && err == nil})
		}
		for hostID, found := range matchDevices(rows, devices) {
			h := index[hostID]
			if h.Manual || h.Excluded {
				continue
			}
			for _, device := range found {
				h.Devices = append(h.Devices, HostDevice{ServerID: server.ID, Device: device})
			}
		}
	}
	return hosts, problems, nil
}

// AllDevices lists the devices of all servers by the ID of the server.
func (s *Service) AllDevices(ctx context.Context, d *database.DB) (map[string][]prtg.Device, []Problem, error) {
	servers, err := d.Queries.ListPRTGServers(ctx)
	if err != nil {
		return nil, nil, err
	}
	all := map[string][]prtg.Device{}
	var problems []Problem
	for _, server := range servers {
		devices, err := s.devices(ctx, server, false)
		if err != nil {
			problems = append(problems, Problem{server, err})
		}
		all[server.ID] = devices
	}
	return all, problems, nil
}

// Work is what a host is paused for: a patch run, or a restart.
type Work struct {
	HostID string
	RunID  string
	// CommandID and RestartAt belong to a restart.
	CommandID string
	RestartAt time.Time
}

func (w Work) message() string {
	if w.CommandID != "" {
		return "Restart by Patchhaven"
	}
	return "Patching by Patchhaven"
}

// Pause pauses the devices of a host. It never keeps the work from starting: what went wrong is
// logged and shown with the run. It reports whether it had anything to do.
func (s *Service) Pause(ctx context.Context, d *database.DB, w Work) bool {
	servers, err := d.Queries.ListPRTGServers(ctx)
	if err != nil {
		s.log.Error("prtg: list servers", "error", err)
		return false
	}
	if len(servers) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, pauseTimeout)
	defer cancel()
	if err := s.pause(ctx, d, servers, w); err != nil {
		s.log.Error("prtg: pause", "host_id", w.HostID, "error", err)
	}
	return true
}

func (s *Service) pause(ctx context.Context, d *database.DB, servers []db.PrtgServer, w Work) error {
	hosts, problems, err := s.hosts(ctx, d, servers, false)
	if err != nil {
		return err
	}
	var host *Host
	for i := range hosts {
		if hosts[i].ID == w.HostID {
			host = &hosts[i]
		}
	}
	if host == nil || host.Excluded {
		return nil
	}
	var errs []error
	for _, p := range problems {
		s.log.Warn("prtg: server cannot be used", "server", p.Server.Name, "host_id", w.HostID, "error", p.Err)
		errs = append(errs, s.insert(ctx, d, host, w, p.Server.ID, prtg.Device{}, StatusFailed, p.Err, time.Time{}))
	}
	for _, device := range host.Devices {
		for _, server := range servers {
			if server.ID != device.ServerID || failedServer(problems, server.ID) {
				continue
			}
			if device.Missing {
				errs = append(errs, s.insert(ctx, d, host, w, server.ID, device.Device, StatusFailed, errors.New("PRTG does not have this device any more"), time.Time{}))
				continue
			}
			errs = append(errs, s.pauseDevice(ctx, d, server, host, device.Device, w))
		}
	}
	return errors.Join(errs...)
}

func failedServer(problems []Problem, id string) bool {
	for _, p := range problems {
		if p.Server.ID == id {
			return true
		}
	}
	return false
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (w Work) restartAt() pgtype.Timestamp {
	return pgtype.Timestamp{Time: w.RestartAt.UTC(), Valid: !w.RestartAt.IsZero()}
}

func (s *Service) insert(ctx context.Context, d *database.DB, host *Host, w Work, serverID string, device prtg.Device, status string, problem error, until time.Time) error {
	p := db.InsertPRTGPauseParams{
		ID: uuid.New().String(), ServerID: serverID, DeviceID: device.ID, DeviceName: device.Name, HostID: &host.ID, HostName: host.FriendlyName,
		PatchRunID: nilIfEmpty(w.RunID), CommandID: nilIfEmpty(w.CommandID), Status: status, RestartAt: w.restartAt(), BootTime: host.BootTime,
		PausedUntil: pgtype.Timestamp{Time: until.UTC(), Valid: !until.IsZero()}, CreatedAt: pgtime.From(s.now()),
	}
	if problem != nil {
		p.ErrorMessage = errorText(problem)
	}
	// PRTG has already done its part, so a cancelled request must not lose it.
	return d.Queries.InsertPRTGPause(context.WithoutCancel(ctx), p)
}

func (s *Service) pauseDevice(ctx context.Context, d *database.DB, server db.PrtgServer, host *Host, device prtg.Device, w Work) error {
	defer deviceLock(server.ID, device.ID)()
	now := s.now()
	active, err := d.Queries.ListActivePRTGPausesOfDevice(ctx, db.ListActivePRTGPausesOfDeviceParams{ServerID: server.ID, DeviceID: device.ID})
	if err != nil {
		return err
	}
	var until time.Time
	for _, p := range active {
		if p.PausedUntil.Time.After(until) {
			until = p.PausedUntil.Time
		}
	}
	if device.Paused && len(active) == 0 {
		// Otherwise it is only the pause that Patchhaven has just ended.
		own, err := d.Queries.PRTGDeviceResumedSince(ctx, db.PRTGDeviceResumedSinceParams{ServerID: server.ID, DeviceID: device.ID, ResumedAt: pgtime.From(now.Add(-statusLag))})
		if err != nil {
			return err
		}
		if !own {
			return s.insert(ctx, d, host, w, server.ID, device, StatusSkipped, errors.New(skippedMessage), time.Time{})
		}
	}
	// A pause that goes on must still cover a restart.
	needed := restartLimit + settle + max(0, w.RestartAt.Sub(now))
	var problem error
	if until.Before(now.Add(needed)) {
		duration := max(needed, time.Duration(server.MaxPauseMinutes)*time.Minute)
		err := s.call(ctx, server, func(c Client) error { return c.Pause(ctx, device.ID, duration, w.message()) })
		var refused *prtg.RefusedError
		if err != nil {
			s.log.Warn("prtg: device not paused", "server", server.Name, "device", device.Name, "host_id", host.ID, "error", err)
			if errors.As(err, &refused) {
				return s.insert(ctx, d, host, w, server.ID, device, StatusFailed, err, time.Time{})
			}
			// PRTG may have done it all the same, so the device is resumed afterwards.
			problem = fmt.Errorf("PRTG did not confirm the pause: %w", err)
		}
		until = now.Add(duration)
		s.log.Info("prtg: device paused", "server", server.Name, "device", device.Name, "host_id", host.ID, "patch_run_id", w.RunID)
	}
	continued := false
	for _, p := range active {
		if p.HostID == nil || *p.HostID != host.ID {
			continue
		}
		sameRun := w.RunID != "" && p.PatchRunID != nil && *p.PatchRunID == w.RunID
		if w.CommandID == "" && !sameRun {
			continue
		}
		created := p.CreatedAt
		if sameRun {
			created = pgtime.From(now)
		}
		if err := d.Queries.ContinuePRTGPause(context.WithoutCancel(ctx), db.ContinuePRTGPauseParams{
			ID: p.ID, CommandID: nilIfEmpty(w.CommandID), RestartAt: w.restartAt(), BootTime: host.BootTime, PausedUntil: pgtime.From(until), CreatedAt: created,
		}); err != nil {
			return err
		}
		continued = true
	}
	if continued {
		return nil
	}
	return s.insert(ctx, d, host, w, server.ID, device, StatusActive, problem, until)
}

func (s *Service) call(ctx context.Context, server db.PrtgServer, do func(Client) error) error {
	if ctx.Err() != nil {
		return errors.New("PRTG took too long to answer")
	}
	c, err := s.connect(server)
	if err != nil {
		return err
	}
	defer c.Close()
	return do(c)
}

// Tend resumes the devices of hosts whose work is over.
func (s *Service) Tend(ctx context.Context, d *database.DB) error {
	rows, err := d.Queries.ListActivePRTGPauseIDs(ctx)
	if err != nil {
		return err
	}
	away := map[string]error{} // servers that did not answer in this pass
	for _, row := range rows {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.tendOne(ctx, d, row, away); err != nil {
			return err
		}
	}
	return d.Queries.PrunePRTGPauses(ctx, pgtime.From(s.now().Add(-keepHistory)))
}

func (s *Service) tendOne(ctx context.Context, d *database.DB, row db.ListActivePRTGPauseIDsRow, away map[string]error) error {
	defer deviceLock(row.ServerID, row.DeviceID)()
	now := s.now()
	// Read under the lock, because a restart may just have taken the pause over.
	state, err := d.Queries.GetActivePRTGPause(ctx, db.GetActivePRTGPauseParams{
		ID: row.ID, QueuedSince: pgtime.From(now.Add(-dispatchWait)), CompletedSince: pgtime.From(now.Add(-restartWait)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	p := state.PrtgPause
	if !now.Before(p.PausedUntil.Time) {
		s.log.Warn("prtg: pause ran out", "device", p.DeviceName, "host", p.HostName)
		return s.finish(ctx, d, p.ID, StatusExpired, errors.New(expiredMessage), p.PausedUntil.Time)
	}
	over, problem := s.over(state, now)
	switch {
	case !over && !p.EndedAt.Valid:
		return nil
	case !over:
		return d.Queries.SetPRTGPauseEnded(ctx, db.SetPRTGPauseEndedParams{ID: p.ID})
	case problem == nil && !p.EndedAt.Valid:
		return d.Queries.SetPRTGPauseEnded(ctx, db.SetPRTGPauseEndedParams{ID: p.ID, EndedAt: pgtime.From(now)})
	case problem == nil && now.Before(p.EndedAt.Time.Add(settle)):
		return nil
	}
	err = away[p.ServerID]
	if err == nil {
		err = s.resume(ctx, d, p)
	}
	if err == nil {
		s.log.Info("prtg: device resumed", "device", p.DeviceName, "host", p.HostName)
		return s.finish(ctx, d, p.ID, StatusResumed, problem, now)
	}
	var refused *prtg.RefusedError
	if !errors.As(err, &refused) {
		away[p.ServerID] = err
	}
	s.log.Warn("prtg: device not resumed, trying again", "device", p.DeviceName, "host", p.HostName, "error", err)
	return d.Queries.SetPRTGPauseError(ctx, db.SetPRTGPauseErrorParams{ID: p.ID, ErrorMessage: errorText(fmt.Errorf("could not be resumed yet: %w", err))})
}

func (s *Service) finish(ctx context.Context, d *database.DB, id, status string, problem error, at time.Time) error {
	p := db.FinishPRTGPauseParams{ID: id, Status: status, ResumedAt: pgtime.From(at)}
	if problem != nil {
		p.ErrorMessage = errorText(problem)
	}
	return d.Queries.FinishPRTGPause(context.WithoutCancel(ctx), p)
}

// over reports whether the work on a host is done. The problem says what is wrong with the
// host, and is a reason to resume its sensors at once.
func (s *Service) over(state db.GetActivePRTGPauseRow, now time.Time) (over bool, problem error) {
	p := state.PrtgPause
	if p.HostID == nil || state.ApiID == nil {
		return true, nil
	}
	if state.Patching || state.RestartDue {
		return false, nil
	}
	refused := state.CommandStatus != nil && (*state.CommandStatus == "failed" || *state.CommandStatus == "cancelled")
	if !p.RestartAt.Valid || refused {
		return true, nil
	}
	back := now.After(p.RestartAt.Time.Add(restartGrace))
	if p.BootTime.Valid && state.HostBootTime.Valid {
		back = state.HostBootTime.Time.Sub(p.BootTime.Time).Abs() > bootTimeJitter
	}
	connected := s.agents.IsConnected(*state.ApiID)
	switch {
	case back && connected:
		return true, nil
	case !now.After(p.RestartAt.Time.Add(restartLimit)):
		return false, nil
	case connected:
		return true, errors.New(notRestartedMessage)
	}
	return true, errors.New(notBackMessage)
}

// resume resumes a device, unless it is still paused for something else.
func (s *Service) resume(ctx context.Context, d *database.DB, p db.PrtgPause) error {
	active, err := d.Queries.ListActivePRTGPausesOfDevice(ctx, db.ListActivePRTGPausesOfDeviceParams{ServerID: p.ServerID, DeviceID: p.DeviceID})
	if err != nil {
		return err
	}
	if len(active) > 1 {
		return nil
	}
	server, err := d.Queries.GetPRTGServer(ctx, p.ServerID)
	if err != nil {
		return err
	}
	return s.call(ctx, server, func(c Client) error { return c.Resume(ctx, p.DeviceID) })
}

// Release resumes the devices of a server that is about to be deleted, as far as it answers.
// PRTG resumes the others by itself.
func (s *Service) Release(ctx context.Context, d *database.DB, server db.PrtgServer) error {
	ctx, cancel := context.WithTimeout(ctx, pauseTimeout)
	defer cancel()
	rows, err := d.Queries.ListActivePRTGPauseIDs(ctx)
	if err != nil {
		return err
	}
	done := map[int64]bool{}
	for _, row := range rows {
		if row.ServerID != server.ID || done[row.DeviceID] {
			continue
		}
		done[row.DeviceID] = true
		if err := s.call(ctx, server, func(c Client) error { return c.Resume(ctx, row.DeviceID) }); err != nil {
			s.log.Warn("prtg: device of a deleted server not resumed", "server", server.Name, "device_id", row.DeviceID, "error", err)
		}
	}
	return nil
}

// errorText makes an error presentable: it starts with a capital letter and is not too long.
func errorText(err error) *string {
	text := []rune(strings.ToValidUTF8(strings.ReplaceAll(err.Error(), "\x00", ""), ""))
	if len(text) > maxErrorLength {
		text = append(text[:maxErrorLength], '…')
	}
	if len(text) > 0 {
		text[0] = unicode.ToUpper(text[0])
	}
	out := string(text)
	return &out
}
