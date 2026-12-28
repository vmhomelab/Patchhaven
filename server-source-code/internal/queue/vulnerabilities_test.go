package queue

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vulns"
	"github.com/alicebob/miniredis/v2"
	"github.com/hibiken/asynq"
)

func TestVulnerabilityHostCheckDownloadsMissingList(t *testing.T) {
	d := pgtest.OpenEmpty(t)
	ctx := context.Background()
	for id, os := range map[string]string{"deb": "Debian", "arch": "Arch Linux"} {
		if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key) VALUES ($1, $1, $2, '12', NOW(), $1, $1)`, id, os); err != nil {
			t.Fatal(err)
		}
	}
	opts := asynq.RedisClientOpt{Addr: miniredis.RunT(t).Addr()}
	qc, inspector := asynq.NewClient(opts), asynq.NewInspector(opts)
	t.Cleanup(func() { _, _ = qc.Close(), inspector.Close() })
	h := NewVulnerabilityHostCheckHandler(d, nil, qc, vulns.NewService(slog.New(slog.NewTextHandler(io.Discard, nil))))
	check := func(id string) {
		t.Helper()
		b, _ := json.Marshal(VulnerabilityHostPayload{HostID: id})
		if err := h.ProcessTask(ctx, asynq.NewTask(TypeVulnerabilityHostCheck, b)); err != nil {
			t.Fatal(err)
		}
	}
	check("arch")
	check("gone")
	if tasks, _ := inspector.ListPendingTasks(QueueVulnerabilities); len(tasks) != 0 {
		t.Fatalf("queued %d tasks for hosts without a list", len(tasks))
	}
	check("deb")
	check("deb")
	if tasks, _ := inspector.ListPendingTasks(QueueVulnerabilities); len(tasks) != 1 || tasks[0].Type != TypeVulnerabilitySync {
		t.Fatalf("queued = %+v", tasks)
	}
}
