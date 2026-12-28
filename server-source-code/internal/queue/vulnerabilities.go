package queue

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vulns"
	"github.com/hibiken/asynq"
)

const (
	vulnerabilitySyncTimeout = time.Hour
	vulnerabilityHostTimeout = 5 * time.Minute
)

// VulnerabilityHostPayload names the host to check.
type VulnerabilityHostPayload struct {
	Host   string `json:"host,omitempty"` // context, as in AutomationPayload
	HostID string `json:"host_id"`
}

// EnqueueVulnerabilitySync downloads the vulnerability lists and checks all hosts. One that is
// already waiting or running is enough.
func EnqueueVulnerabilitySync(qc *asynq.Client, host string) error {
	if qc == nil {
		return errors.New("queue is not available")
	}
	payload, err := json.Marshal(AutomationPayload{Host: host})
	if err != nil {
		return err
	}
	_, err = qc.Enqueue(asynq.NewTask(TypeVulnerabilitySync, payload), asynq.Queue(QueueVulnerabilities),
		asynq.Unique(vulnerabilitySyncTimeout), asynq.Timeout(vulnerabilitySyncTimeout), asynq.MaxRetry(1), asynq.Retention(AutomationRetention))
	if errors.Is(err, asynq.ErrDuplicateTask) {
		return nil
	}
	return err
}

// EnqueueVulnerabilityHostCheck checks one host against the lists already downloaded.
func EnqueueVulnerabilityHostCheck(qc *asynq.Client, host, hostID string) error {
	if qc == nil {
		return nil
	}
	payload, err := json.Marshal(VulnerabilityHostPayload{Host: host, HostID: hostID})
	if err != nil {
		return err
	}
	_, err = qc.Enqueue(asynq.NewTask(TypeVulnerabilityHostCheck, payload), asynq.Queue(QueueVulnerabilities),
		asynq.Timeout(vulnerabilityHostTimeout), asynq.MaxRetry(2))
	return err
}

// VulnerabilitySyncHandler handles vulnerability-sync jobs.
type VulnerabilitySyncHandler struct {
	defaultDB *database.DB
	poolCache *hostctx.PoolCache
	service   *vulns.Service
	log       *slog.Logger
}

// NewVulnerabilitySyncHandler creates the handler.
func NewVulnerabilitySyncHandler(defaultDB *database.DB, poolCache *hostctx.PoolCache, service *vulns.Service, log *slog.Logger) *VulnerabilitySyncHandler {
	return &VulnerabilitySyncHandler{defaultDB: defaultDB, poolCache: poolCache, service: service, log: log}
}

// ProcessTask implements asynq.Handler. Without a payload it covers every context.
func (h *VulnerabilitySyncHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	if len(t.Payload()) > 0 {
		ctx, d, err := resolveDBFromPayload(ctx, t.Payload(), h.defaultDB, h.poolCache)
		if err != nil {
			return err
		}
		return h.service.Sync(ctx, d)
	}
	var errs []error
	forEachDB(ctx, h.defaultDB, h.poolCache, func(ctx context.Context, d *database.DB, host string) {
		if err := h.service.Sync(ctx, d); err != nil {
			h.log.Warn("vulnerability check failed", "context", host, "error", err)
			errs = append(errs, err)
		}
	})
	return errors.Join(errs...)
}

// VulnerabilityHostCheckHandler handles vulnerability-host-check jobs, one per agent report.
type VulnerabilityHostCheckHandler struct {
	defaultDB   *database.DB
	poolCache   *hostctx.PoolCache
	queueClient *asynq.Client
	service     *vulns.Service
}

// NewVulnerabilityHostCheckHandler creates the handler.
func NewVulnerabilityHostCheckHandler(defaultDB *database.DB, poolCache *hostctx.PoolCache, queueClient *asynq.Client, service *vulns.Service) *VulnerabilityHostCheckHandler {
	return &VulnerabilityHostCheckHandler{defaultDB: defaultDB, poolCache: poolCache, queueClient: queueClient, service: service}
}

// ProcessTask implements asynq.Handler. The first host with a new operating system has its
// list downloaded.
func (h *VulnerabilityHostCheckHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p VulnerabilityHostPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return errors.Join(err, asynq.SkipRetry)
	}
	ctx, d, err := resolveDBForHost(ctx, p.Host, h.defaultDB, h.poolCache)
	if err != nil {
		return err
	}
	status, err := h.service.CheckHost(ctx, d, p.HostID)
	if err != nil || status != vulns.StatusPending {
		return err
	}
	return EnqueueVulnerabilitySync(h.queueClient, p.Host)
}
