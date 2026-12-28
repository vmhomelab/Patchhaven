package handler

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

func TestRenderHostMetrics(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	yes, version, hostname := true, "2.2.1", "web.example.com"
	hosts := []models.Host{
		{
			ID: "h1", FriendlyName: "web \"1\"\\a\nb", Hostname: &hostname, OSType: "debian", OSVersion: "13",
			Status: "active", LastUpdate: now, AgentVersion: &version, NeedsReboot: &yes,
			DiskDetails: models.JSON(`[
				{"name":"/dev/sda1","mountpoint":"/","totalBytes":1000,"usedBytes":250,"freeBytes":750,"usedPercent":25},
				{"name":"/dev/sda1","mountpoint":"/","totalBytes":1000,"usedBytes":250,"freeBytes":750,"usedPercent":25},
				{"name":"/dev/sr0","mountpoint":"/cdrom","totalBytes":10,"usedBytes":10,"usedPercent":100,"readOnly":true}]`),
		},
		{ID: "h2", FriendlyName: "gone", Status: "active", LastUpdate: now.Add(-3 * time.Hour), AgentVersion: &version},
		{ID: "h3", FriendlyName: "new", Status: "pending", LastUpdate: now},
	}
	groups := map[string][]models.HostGroup{"h1": {{Name: "Web"}, {Name: "Prod"}}}
	stats := map[string]store.HostPackageStats{"h1": {Total: 500, Outdated: 7, Security: 2}}
	out := renderHostMetrics(hosts, groups, stats, now.Add(-2*time.Hour))

	const h1 = `host_id="h1",host="web \"1\"\\a\nb"`
	for _, want := range []string{
		"# TYPE patchhaven_host_pending_updates gauge\n",
		"patchhaven_hosts 3\n",
		`patchhaven_host_info{` + h1 + `,hostname="web.example.com",ip="",os_type="debian",os_version="13",agent_version="2.2.1"} 1` + "\n",
		`patchhaven_host_group_info{` + h1 + `,group="Prod"} 1` + "\n",
		`patchhaven_host_pending_updates{` + h1 + "} 7\n",
		`patchhaven_host_pending_security_updates{` + h1 + "} 2\n",
		`patchhaven_host_reboot_required{` + h1 + "} 1\n",
		`patchhaven_host_last_report_timestamp_seconds{` + h1 + "} 1800000000\n",
		`patchhaven_host_disk_used_ratio{` + h1 + `,device="/dev/sda1",mountpoint="/"} 0.25` + "\n",
		`patchhaven_host_disk_free_bytes{` + h1 + `,device="/dev/sda1",mountpoint="/"} 750` + "\n",
		`patchhaven_host_reporting{host_id="h2",host="gone"} 0` + "\n",
		`patchhaven_host_reporting{host_id="h3",host="new"} 0` + "\n",
	} {
		if n := strings.Count(out, want); n != 1 {
			t.Errorf("%q appears %d times, want once", want, n)
		}
	}
	for _, unwanted := range []string{
		"/cdrom",
		`patchhaven_host_pending_updates{host_id="h2"`,
		`patchhaven_host_reboot_required{host_id="h3"`,
	} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q in output", unwanted)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
}

func TestPrometheusMetrics_KeyIsReadOnly(t *testing.T) {
	f := newEnrolFixture(t)
	tokens := store.NewAutoEnrollmentStore(f.d)
	h := middleware.ApiAuthForIntegration(tokens, integrationTypePrometheus, slog.Default())(
		http.HandlerFunc(NewPrometheusHandler(f.hosts).Metrics))
	scrape := func(key, secret string) (int, string, string) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/prometheus/metrics", nil)
		if key != "" {
			req.SetBasicAuth(key, secret)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		body, _ := io.ReadAll(rec.Body)
		return rec.Code, rec.Header().Get("Content-Type"), string(body)
	}

	id, key, secret := f.token(100, 0)
	if code, _, _ := scrape("", ""); code != http.StatusUnauthorized {
		t.Fatalf("without credentials: %d, want 401", code)
	}
	if code, _, _ := scrape(key, secret); code != http.StatusUnauthorized {
		t.Fatalf("with an enrolment token: %d, want 401", code)
	}

	if _, err := f.d.Exec(context.Background(),
		`UPDATE auto_enrollment_tokens SET metadata = '{"integration_type":"prometheus"}' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	code, contentType, body := scrape(key, secret)
	if code != http.StatusOK || contentType != prometheusContentType || !strings.Contains(body, "patchhaven_hosts ") {
		t.Fatalf("with a metrics key: %d %q %s", code, contentType, body)
	}
	if code, _ := f.enrol(key, secret, map[string]interface{}{"friendly_name": "intruder"}); code != http.StatusForbidden {
		t.Fatalf("enrolling with a metrics key: %d, want 403", code)
	}
}
