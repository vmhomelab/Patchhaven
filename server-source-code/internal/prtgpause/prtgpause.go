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
	pauseTimeout = 30 * time.Second // patching waits this long at most
	viewTimeout  = 2 * time.Second  // the page asks again until the list is there
	maxRequests  = 4                // at once for each server

	// How old the list of devices may be when it is used, and otherwise. After an
	// error it is read again after a sixth of that.
	viewMaxAge = 5 * time.Minute
	idleMaxAge = time.Hour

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
	Device(ctx context.Context, id int64) (*prtg.Device, error)
	HasDevices(ctx context.Context) (bool, error)
	Pause(ctx context.Context, device int64, duration time.Duration, message string) error
	Resume(ctx context.Context, device int64) error
	Close()
}

type agents interface {
	IsConnected(apiID string) bool
}

// Service pauses and resumes devices.
type Service struct {
	// Dial creates a client. Tests replace it.
	Dial func(prtg.Config) (Client, error)

	enc    *util.Encryption
	agents agents
	log    *slog.Logger
	now    func() time.Time
}

// New creates the service.
func New(enc *util.Encryption, agents agents, log *slog.Logger) *Service {
	return &Service{
		enc: enc, agents: agents, log: log, now: time.Now,
		Dial: func(cfg prtg.Config) (Client, error) { return prtg.New(cfg) },
	}
}

// locks keeps a pause and the end of another from overtaking each other on the same device. It
// is shared, because the API and the queue each have a service.
var locks sync.Map

// requests limits how many requests a server gets at once. Many of them would slow it down.
var requests sync.Map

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

// Check signs in to a server and reports whether the API key sees any devices.
func (s *Service) Check(ctx context.Context, server db.PrtgServer) (bool, error) {
	c, err := s.connect(server)
	if err != nil {
		return false, err
	}
	defer c.Close()
	return c.HasDevices(ctx)
}

// listing is the list of all devices of a server. A large PRTG takes long to send it, so it is
// read in the background, and the last one stays in use until the next is there.
type listing struct {
	devices []prtg.Device
	known   bool // devices were read at least once
	err     error
	tried   time.Time     // when the last request began
	done    chan struct{} // closed when the running request ends, nil when there is none
}

// listings are shared for the same reason as the locks.
var (
	listingsMu sync.Mutex
	listings   = map[string]*listing{}
)

// ErrLoading means that PRTG has not sent the list of its devices yet.
var ErrLoading = errors.New("PRTG is still sending the list of its devices")

// refreshListing has the devices of a server read again if the last list is older than maxAge.
func (s *Service) refreshListing(server db.PrtgServer, maxAge time.Duration) *listing {
	key := server.ID + "/" + server.UpdatedAt.Time.String()
	now := s.now()
	listingsMu.Lock()
	defer listingsMu.Unlock()
	l := listings[key]
	if l == nil {
		for k := range listings { // of the connection as it was before a change
			if strings.HasPrefix(k, server.ID+"/") {
				delete(listings, k)
			}
		}
		l = &listing{}
		listings[key] = l
	}
	if l.err != nil {
		maxAge /= 6
	}
	if l.done == nil && (l.tried.IsZero() || now.Sub(l.tried) >= maxAge) {
		l.tried, l.done = now, make(chan struct{})
		go s.readListing(server, l)
	}
	return l
}

func (s *Service) readListing(server db.PrtgServer, l *listing) {
	begin := time.Now()
	c, err := s.connect(server)
	var devices []prtg.Device
	if err == nil {
		devices, err = c.Devices(context.Background()) // the client limits the time
		c.Close()
	}
	if err != nil {
		s.log.Warn("prtg: devices not listed", "server", server.Name, "duration", time.Since(begin), "error", err)
	} else {
		s.log.Info("prtg: devices listed", "server", server.Name, "duration", time.Since(begin), "devices", len(devices))
	}
	listingsMu.Lock()
	defer listingsMu.Unlock()
	if l.err = err; err == nil {
		l.devices, l.known = devices, true
	}
	close(l.done)
	l.done = nil
}

// devices lists the devices of a server. When there is no list yet, it waits for one until the
// context ends. With an error, known tells whether the devices of an earlier list are returned.
func (s *Service) devices(ctx context.Context, server db.PrtgServer, maxAge time.Duration) (devices []prtg.Device, known bool, err error) {
	l := s.refreshListing(server, maxAge)
	listingsMu.Lock()
	defer listingsMu.Unlock()
	if done := l.done; done != nil && (!l.known || maxAge == 0) {
		listingsMu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
		}
		listingsMu.Lock()
	}
	if l.done != nil {
		return l.devices, l.known, ErrLoading
	}
	return l.devices, l.known, l.err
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

// Problem says why the devices of a server are not known, or not up to date.
type Problem struct {
	Server db.PrtgServer
	Err    error
	// Outdated is set when the devices come from an earlier answer.
	Outdated bool
}

// Hosts lists all hosts with their devices.
func (s *Service) Hosts(ctx context.Context, d *database.DB, fresh bool) ([]Host, []Problem, error) {
	servers, err := d.Queries.ListPRTGServers(ctx)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, viewTimeout)
	defer cancel()
	maxAge := viewMaxAge
	if fresh {
		maxAge = 0
	}
	return s.hosts(ctx, d, servers, maxAge)
}

func (s *Service) hosts(ctx context.Context, d *database.DB, servers []db.PrtgServer, maxAge time.Duration) ([]Host, []Problem, error) {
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
		devices, known, err := s.devices(ctx, server, maxAge)
		if err != nil {
			problems = append(problems, Problem{server, err, known})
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
	ctx, cancel := context.WithTimeout(ctx, viewTimeout)
	defer cancel()
	all := map[string][]prtg.Device{}
	var problems []Problem
	for _, server := range servers {
		devices, known, err := s.devices(ctx, server, viewMaxAge)
		if err != nil {
			problems = append(problems, Problem{server, err, known})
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
	host, problems, err := s.hostOf(ctx, d, servers, w.HostID)
	if err != nil || host == nil || host.Excluded {
		return err
	}
	var errs []error
	for _, p := range problems {
		if p.Outdated {
			continue
		}
		s.log.Warn("prtg: server cannot be used", "server", p.Server.Name, "host_id", w.HostID, "error", p.Err)
		errs = append(errs, s.insert(ctx, d, host, w, p.Server.ID, prtg.Device{}, StatusFailed, p.Err, time.Time{}))
	}
	for _, device := range host.Devices {
		for _, server := range servers {
			if server.ID == device.ServerID {
				errs = append(errs, s.pauseDevice(ctx, d, server, host, device.Device, w))
			}
		}
	}
	return errors.Join(errs...)
}

// hostOf finds the devices of one host. Those chosen by hand are known without asking PRTG.
func (s *Service) hostOf(ctx context.Context, d *database.DB, servers []db.PrtgServer, id string) (*Host, []Problem, error) {
	chosen, err := d.Queries.ListPRTGHostDevices(ctx)
	if err != nil {
		return nil, nil, err
	}
	var devices []HostDevice
	for _, c := range chosen {
		if c.HostID == id {
			devices = append(devices, HostDevice{ServerID: c.ServerID, Device: prtg.Device{ID: c.DeviceID, Name: c.DeviceName}})
		}
	}
	if len(devices) > 0 {
		servers = nil
	}
	hosts, problems, err := s.hosts(ctx, d, servers, viewMaxAge)
	if err != nil {
		return nil, nil, err
	}
	for i := range hosts {
		if hosts[i].ID == id {
			if len(devices) > 0 {
				hosts[i].Devices = devices
			}
			return &hosts[i], problems, nil
		}
	}
	return nil, nil, nil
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
	// The list of devices may be old, so look at the device itself.
	var current *prtg.Device
	err = s.call(ctx, server, func(c Client) (err error) {
		current, err = c.Device(ctx, device.ID)
		return err
	})
	if err == nil && current == nil {
		err = errors.New("PRTG does not have this device any more")
	}
	if err != nil && len(active) == 0 {
		s.log.Warn("prtg: device not paused", "server", server.Name, "device", device.Name, "host_id", host.ID, "error", err)
		return s.insert(ctx, d, host, w, server.ID, device, StatusFailed, err, time.Time{})
	}
	if current != nil {
		device = *current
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
	all, _ := requests.LoadOrStore(server.ID, make(chan struct{}, maxRequests))
	slots := all.(chan struct{})
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return prtg.ErrTimeout
	}
	c, err := s.connect(server)
	if err != nil {
		return err
	}
	defer c.Close()
	return do(c)
}

// InUse reports whether there is a server to pause devices on.
func (s *Service) InUse(ctx context.Context, d *database.DB) bool {
	servers, err := d.Queries.ListPRTGServers(ctx)
	return err == nil && len(servers) > 0
}

// Tend resumes the devices of hosts whose work is over. It also keeps a list of the devices of
// each server at hand, so that patching does not have to wait for it.
func (s *Service) Tend(ctx context.Context, d *database.DB) error {
	servers, err := d.Queries.ListPRTGServers(ctx)
	if err != nil {
		return err
	}
	for _, server := range servers {
		s.refreshListing(server, idleMaxAge)
	}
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
