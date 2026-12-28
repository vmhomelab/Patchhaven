// Package homeassistant shows the pending updates of every host in Home Assistant, over MQTT, and
// installs them from there if that is allowed.
package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
)

const (
	publishInterval = 30 * time.Second
	// Two servers with the same client ID would throw each other out again and again.
	reconnectAfter = 10 * time.Second
	shutdownTime   = 3 * time.Second

	leaderKey = "patchhaven:home-assistant:leader"
	leaderTTL = 90 * time.Second

	// A host that is offline when the update is started is not patched hours later.
	startWindow = 2 * time.Hour

	// Source marks the runs that were started from Home Assistant in their policy snapshot.
	Source = "home_assistant"
)

type agentStatus interface {
	IsConnected(apiID string) bool
}

type taskEnqueuer interface {
	Enqueue(task *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error)
}

// Service keeps the connection to the broker. Only one of several servers has it at a time.
type Service struct {
	db              *database.DB
	rdb             *redis.Client
	agents          agentStatus
	tasks           taskEnqueuer
	enc             *util.Encryption
	resolveTimezone func(*string) string
	serverID        string
	version         string
	log             *slog.Logger

	wake     chan struct{}
	installs chan string

	// Used only by the goroutine of Run.
	conn        *connection
	connKey     connectionKey
	lastAttempt time.Time
	status      *string
}

// connectionKey is everything that needs a new connection when it changes.
type connectionKey struct {
	Broker
	topics topics
}

// New creates the service. rdb may be nil when there is only one server.
func New(d *database.DB, rdb *redis.Client, agents agentStatus, tasks taskEnqueuer, enc *util.Encryption, resolveTimezone func(*string) string, serverID, version string, log *slog.Logger) *Service {
	return &Service{
		db: d, rdb: rdb, agents: agents, tasks: tasks, enc: enc, resolveTimezone: resolveTimezone,
		serverID: serverID, version: version, log: log,
		wake: make(chan struct{}, 1), installs: make(chan string, 100),
	}
}

// Wake applies changed settings at once instead of with the next pass.
func (s *Service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run publishes the hosts until ctx ends.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(publishInterval)
	defer ticker.Stop()
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTime)
		defer cancel()
		s.disconnect(stopCtx, true)
		s.resign(stopCtx)
	}()
	for {
		if err := s.step(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("home assistant: publish", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		case id := <-s.installs:
			if err := s.install(ctx, id); err != nil {
				s.log.Warn("home assistant: updates not started", "host_id", id, "error", err)
			}
		}
	}
}

func (s *Service) step(ctx context.Context) error {
	leader, err := s.lead(ctx)
	if err != nil {
		return err
	}
	if !leader {
		// The server that took over has announced itself already.
		s.disconnect(ctx, false)
		s.status = nil
		return nil
	}
	cfg, err := s.db.Queries.GetHomeAssistantSettings(ctx)
	if err != nil {
		return fmt.Errorf("load settings: %w", err)
	}
	if !cfg.Enabled {
		if s.conn != nil {
			s.removeAll(ctx)
			s.disconnect(ctx, true)
		}
		return s.setStatus(ctx, "")
	}
	if s.conn != nil && !s.conn.client.IsConnectionOpen() {
		s.disconnect(ctx, false)
	}
	key, err := s.key(cfg)
	if err != nil {
		return errors.Join(err, s.setStatus(ctx, Problem(err)))
	}
	if key != s.connKey {
		if s.conn != nil {
			if key.Host != s.connKey.Host || key.Port != s.connKey.Port || key.topics != s.connKey.topics {
				s.removeAll(ctx)
			}
			s.disconnect(ctx, true)
		}
		s.lastAttempt = time.Time{}
	}
	if s.conn == nil {
		if time.Since(s.lastAttempt) < reconnectAfter {
			return nil
		}
		s.lastAttempt, s.connKey = time.Now(), key
		s.conn, err = connect(ctx, key.Broker, "patchhaven-"+cfg.InstanceID, key.topics, s.onInstall, s.onLost)
		if err != nil {
			s.conn = nil
			return errors.Join(err, s.setStatus(ctx, Problem(err)))
		}
		s.log.Info("home assistant: connected to the broker", "host", key.Host)
	}
	if err := s.publish(ctx, cfg); err != nil {
		return errors.Join(err, s.setStatus(ctx, Problem(err)))
	}
	return s.setStatus(ctx, "")
}

func (s *Service) key(cfg db.HomeAssistantSetting) (connectionKey, error) {
	key := connectionKey{topics: newTopics(cfg.InstanceID, cfg.DiscoveryPrefix)}
	key.Broker = Broker{Host: cfg.Host, Port: int(cfg.Port), TLS: cfg.UseTls, Username: cfg.Username, Fingerprint: cfg.CertFingerprint}
	if cfg.Password == "" {
		return key, nil
	}
	err := errors.New("no encryption key")
	if s.enc != nil {
		key.Password, err = s.enc.Decrypt(cfg.Password)
	}
	if err != nil {
		return key, errors.New("the saved password cannot be read any more. Enter it again")
	}
	return key, nil
}

func (s *Service) onInstall(hostID string) {
	select {
	case s.installs <- hostID:
	default:
		s.log.Warn("home assistant: too many install commands, dropped one", "host_id", hostID)
	}
}

func (s *Service) onLost(err error) {
	s.log.Warn("home assistant: connection to the broker lost", "error", err)
	s.Wake()
}

func (s *Service) disconnect(ctx context.Context, offline bool) {
	if s.conn != nil {
		s.conn.close(ctx, offline)
		s.conn = nil
	}
}

func (s *Service) removeAll(ctx context.Context) {
	for _, id := range s.conn.publishedHosts() {
		if err := s.conn.removeHost(ctx, id); err != nil {
			s.log.Warn("home assistant: remove host", "host_id", id, "error", err)
			return
		}
	}
}

// setStatus saves the state of the connection for the settings page: problem is empty when there is none.
func (s *Service) setStatus(ctx context.Context, problem string) error {
	status := fmt.Sprint(s.conn != nil, problem)
	if s.status != nil && *s.status == status {
		return nil
	}
	params := db.SetHomeAssistantStatusParams{Connected: s.conn != nil}
	if problem != "" {
		params.LastError = &problem
	}
	if err := s.db.Queries.SetHomeAssistantStatus(ctx, params); err != nil {
		return err
	}
	s.status = &status
	return nil
}

func (s *Service) publish(ctx context.Context, cfg db.HomeAssistantSetting) error {
	hosts, err := s.hosts(ctx)
	if err != nil {
		return err
	}
	settings, err := s.db.Queries.GetFirstSettings(ctx)
	if err != nil {
		return fmt.Errorf("load server settings: %w", err)
	}
	srv := server{topics: s.conn.topics, url: webURL(settings.ServerUrl), version: s.version, allowInstall: cfg.AllowInstall}
	current := make(map[string]bool, len(hosts))
	for _, v := range hosts {
		current[v.host.ID] = true
		m, err := srv.messages(v)
		if err != nil {
			return err
		}
		if err := s.conn.publishHost(ctx, m); err != nil {
			return err
		}
	}
	for _, id := range s.conn.publishedHosts() {
		if !current[id] {
			if err := s.conn.removeHost(ctx, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) hosts(ctx context.Context) ([]hostView, error) {
	hosts, err := s.db.Queries.ListHomeAssistantHosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}
	updates, err := s.db.Queries.ListHomeAssistantUpdates(ctx)
	if err != nil {
		return nil, fmt.Errorf("list updates: %w", err)
	}
	exclusions, err := s.db.Queries.ListHomeAssistantExclusions(ctx)
	if err != nil {
		return nil, fmt.Errorf("list exclusions: %w", err)
	}
	excluded := map[string][]string{}
	for _, e := range exclusions {
		excluded[e.HostID] = append(excluded[e.HostID], e.Pattern)
	}
	perHost := map[string][]db.ListHomeAssistantUpdatesRow{}
	for _, u := range updates {
		if !store.PackageExcluded(excluded[u.HostID], u.Name) {
			perHost[u.HostID] = append(perHost[u.HostID], u)
		}
	}
	out := make([]hostView, len(hosts))
	for i, h := range hosts {
		out[i] = hostView{host: h, updates: perHost[h.ID], online: s.agents.IsConnected(h.ApiID)}
	}
	return out, nil
}

// install patches a host like the button in Patchhaven: it follows the patch policy of the host.
func (s *Service) install(ctx context.Context, hostID string) error {
	cfg, err := s.db.Queries.GetHomeAssistantSettings(ctx)
	if err != nil {
		return fmt.Errorf("load settings: %w", err)
	}
	if !cfg.Enabled || !cfg.AllowInstall {
		return errors.New("installing from Home Assistant is switched off")
	}
	hosts, err := s.db.Queries.ListHomeAssistantHosts(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(hosts, func(h db.ListHomeAssistantHostsRow) bool { return h.ID == hostID })
	if i < 0 {
		return errors.New("the host does not exist")
	}
	host := hosts[i]
	windows := store.IsWindowsOSType(host.OsType)
	if windows && !store.WindowsAgentCanPatch(host.AgentVersion) {
		return fmt.Errorf("agent too old: %s", store.WindowsAgentTooOldMessage)
	}
	scheduled, err := s.db.Queries.HasScheduledPatchAll(ctx, hostID)
	if err != nil {
		return err
	}
	if scheduled {
		return errors.New("a patch run is already scheduled for the host")
	}
	settings, err := s.db.Queries.GetFirstSettings(ctx)
	if err != nil {
		return fmt.Errorf("load server settings: %w", err)
	}

	policies := store.NewPatchPoliciesStore(s.db)
	policy, err := policies.ResolveEffectivePolicy(ctx, hostID)
	if err != nil {
		return fmt.Errorf("load patch policy: %w", err)
	}
	runAt, meta := policies.ComputeRunAtWithMeta(policy, s.resolveTimezone(settings.Timezone))
	if meta.Err != nil {
		return fmt.Errorf("patch policy: %w", meta.Err)
	}
	snapshot := map[string]any{"patch_delay_type": "immediate", "source": Source}
	var policyID, policyName *string
	if policy != nil {
		policyID, policyName = &policy.ID, &policy.Name
		snapshot = map[string]any{
			"name": policy.Name, "patch_delay_type": policy.PatchDelayType, "delay_minutes": policy.DelayMinutes,
			"fixed_time_utc": policy.FixedTimeUtc, "timezone": policy.Timezone, "source": Source,
		}
		if policy.PatchDelayType == "fixed_time" {
			snapshot["schedule_timezone"] = meta.Timezone
		}
	}
	policySnapshot, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	delay := time.Until(runAt)
	var scheduledAt *time.Time
	if delay > 0 {
		scheduledAt = &runAt
	}
	startBefore := runAt.Add(startWindow)
	opts := store.CreateRunOpts{StartBefore: &startBefore, SnapshotKeepDays: cfg.SnapshotKeepDays, SnapshotOptional: !cfg.SnapshotRequired}
	if windows {
		all := true
		opts.WindowsIncludeUpdates, opts.WindowsIncludeApps = &all, &all
	}
	payload := queue.RunPatchPayload{HostID: hostID, ApiID: host.ApiID, PatchRunID: uuid.New().String(), PatchType: "patch_all"}
	task, err := queue.NewRunPatchTask(payload)
	if err != nil {
		return err
	}
	runs := store.NewPatchRunsStore(s.db)
	if _, err := runs.CreateRun(ctx, payload.PatchRunID, hostID, "patch-run-"+payload.PatchRunID, payload.PatchType, nil, nil, nil, false, scheduledAt, policyID, policyName, policySnapshot, &opts); err != nil {
		return err
	}
	var enqueueOpts []asynq.Option
	if delay > 0 {
		enqueueOpts = append(enqueueOpts, asynq.ProcessIn(delay))
	}
	if _, err := s.tasks.Enqueue(task, enqueueOpts...); err != nil {
		return errors.Join(err, runs.Delete(ctx, payload.PatchRunID))
	}
	s.log.Info("home assistant: updates started", "host_id", hostID, "patch_run_id", payload.PatchRunID)
	return nil
}

// lead reports whether this server is the one that talks to the broker.
func (s *Service) lead(ctx context.Context) (bool, error) {
	if s.rdb == nil {
		return true, nil
	}
	won, err := s.rdb.SetNX(ctx, leaderKey, s.serverID, leaderTTL).Result()
	if err != nil || won {
		return won, err
	}
	leader, err := s.rdb.Get(ctx, leaderKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) || leader != s.serverID {
		if errors.Is(err, redis.Nil) {
			err = nil
		}
		return false, err
	}
	return true, s.rdb.Expire(ctx, leaderKey, leaderTTL).Err()
}

func (s *Service) resign(ctx context.Context) {
	if s.rdb == nil {
		return
	}
	if leader, err := s.rdb.Get(ctx, leaderKey).Result(); err == nil && leader == s.serverID {
		_ = s.rdb.Del(ctx, leaderKey).Err()
	}
}
