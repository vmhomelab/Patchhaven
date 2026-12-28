package handler

import (
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/alicebob/miniredis/v2"
	"github.com/hibiken/asynq"
)

func newVulnerabilitiesFixture(t *testing.T) (*patchScriptFixture, *asynq.Inspector) {
	f := newPatchScriptFixture(t)
	opts := asynq.RedisClientOpt{Addr: miniredis.RunT(t).Addr()}
	qc, inspector := asynq.NewClient(opts), asynq.NewInspector(opts)
	t.Cleanup(func() { _, _ = qc.Close(), inspector.Close() })
	h := NewVulnerabilitiesHandler(store.NewVulnerabilitiesStore(f.d), qc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.router.Get("/vulnerabilities", h.List)
	f.router.Get("/vulnerabilities/summary", h.Summary)
	f.router.Get("/vulnerabilities/hosts", h.Hosts)
	f.router.Get("/vulnerabilities/hosts/{hostId}", h.Host)
	f.router.Get("/vulnerabilities/{cve}/hosts", h.Occurrences)
	f.router.Put("/vulnerabilities/settings", h.UpdateSettings)
	f.router.Post("/vulnerabilities/sync", h.Sync)

	for _, name := range []string{"web", "db", "new", "arch"} {
		f.exec(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key) VALUES ($1, $1, 'Debian', '12', NOW(), $1, $1)`, name)
	}
	f.exec(`INSERT INTO host_vulnerability_checks (host_id, status, incomplete, checked_at) VALUES ('web', 'ok', true, NOW()), ('db', 'ok', false, NOW()), ('arch', 'unsupported', false, NOW())`)
	f.exec(`INSERT INTO vuln_cves (cve, severity, cvss, summary, published_at) VALUES ('CVE-2026-0001', 'critical', 9.8, 'Bad one', '2026-01-02')`)
	add := func(host, cve, pkg, severity string, rank int, cvss, fixed any) {
		f.exec(`INSERT INTO host_vulnerabilities (host_id, cve, package, packages, installed_version, fixed_version, advisory, severity, severity_rank, cvss, first_seen_at)
			VALUES ($1, $2, $3, ARRAY[$3 || '-bin'], '1', $4, 'DSA-1', $5, $6, $7, '2026-01-03')`, host, cve, pkg, fixed, severity, rank, cvss)
	}
	add("web", "CVE-2026-0001", "openssl", "critical", 4, 9.8, "2")
	add("db", "CVE-2026-0001", "openssl", "critical", 4, 9.8, nil)
	add("web", "CVE-2026-0002", "sudo", "low", 1, nil, nil)
	add("web", "CVE-2026-0002", "sudo_x", "low", 1, nil, nil)
	return f, inspector
}

func column(out map[string]any, key string) []string {
	var got []string
	for _, it := range out["items"].([]any) {
		got = append(got, it.(map[string]any)[key].(string))
	}
	return got
}

func TestVulnerabilityLists(t *testing.T) {
	f, _ := newVulnerabilitiesFixture(t)
	const first, second = "CVE-2026-0001", "CVE-2026-0002"
	for query, want := range map[string][]string{
		"":                       {first, second},
		"?sort=cve&dir=desc":     {second, first},
		"?sort=x;DROP":           {first, second},
		"?limit=1&page=2":        {second},
		"?severity=low":          {second},
		"?fix=available":         {first},
		"?fix=none&host=db":      {first},
		"?search=SUDO_X":         {second},
		"?search=openssl-bin":    {first},
		"?search=db":             {first},
		"?search=nothing%25else": nil,
	} {
		if got := column(f.want(http.StatusOK, "GET", "/vulnerabilities"+query, "x", nil), "cve"); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", query, got, want)
		}
	}
	top := f.want(http.StatusOK, "GET", "/vulnerabilities", "x", nil)["items"].([]any)[0].(map[string]any)
	if top["hosts"] != 2.0 || top["fixable_hosts"] != 1.0 || top["cvss"] != 9.8 || top["summary"] != "Bad one" {
		t.Errorf("first = %v", top)
	}
	f.want(http.StatusBadRequest, "GET", "/vulnerabilities?severity=bad", "x", nil)

	if got := column(f.want(http.StatusOK, "GET", "/vulnerabilities/cve-2026-0002/hosts", "x", nil), "package"); !slices.Equal(got, []string{"sudo", "sudo_x"}) {
		t.Errorf("occurrences = %q", got)
	}
	if got := column(f.want(http.StatusOK, "GET", "/vulnerabilities/CVE-2026-0001/hosts?host=db", "x", nil), "host_id"); !slices.Equal(got, []string{"db"}) {
		t.Errorf("occurrences on one host = %q", got)
	}
	f.want(http.StatusBadRequest, "GET", "/vulnerabilities/openssl/hosts", "x", nil)
}

func TestVulnerabilitiesByHost(t *testing.T) {
	f, _ := newVulnerabilitiesFixture(t)
	out := f.want(http.StatusOK, "GET", "/vulnerabilities/hosts?sort=total&dir=desc", "x", nil)
	if got := column(out, "host_id"); !slices.Equal(got, []string{"web", "db", "arch", "new"}) {
		t.Errorf("hosts = %q", got)
	}
	web := out["items"].([]any)[0].(map[string]any)
	// A CVE in two packages counts once.
	if c := web["counts"].(map[string]any); c["total"] != 2.0 || c["critical"] != 1.0 || c["low"] != 1.0 || c["fixable"] != 1.0 || web["incomplete"] != true {
		t.Errorf("web = %v", web)
	}
	if one := f.want(http.StatusOK, "GET", "/vulnerabilities/hosts/new", "x", nil); one["status"] != nil || one["checked_at"] != nil {
		t.Errorf("unchecked host = %v", one)
	}
	f.want(http.StatusNotFound, "GET", "/vulnerabilities/hosts/none", "x", nil)

	sum := f.want(http.StatusOK, "GET", "/vulnerabilities/summary", "x", nil)
	if c := sum["counts"].(map[string]any); c["total"] != 2.0 || sum["affected_hosts"] != 2.0 || sum["enabled"] != true || sum["running"] != false {
		t.Errorf("summary = %v", sum)
	}
}

func TestVulnerabilitySwitch(t *testing.T) {
	f, inspector := newVulnerabilitiesFixture(t)
	queued := func() int {
		t.Helper()
		tasks, err := inspector.ListPendingTasks(queue.QueueVulnerabilities)
		if err != nil {
			return 0 // the queue does not exist before its first task
		}
		return len(tasks)
	}
	f.want(http.StatusBadRequest, "PUT", "/vulnerabilities/settings", "x", map[string]any{})
	f.want(http.StatusOK, "PUT", "/vulnerabilities/settings", "x", map[string]any{"enabled": false})
	sum := f.want(http.StatusOK, "GET", "/vulnerabilities/summary", "x", nil)
	if sum["enabled"] != false || sum["affected_hosts"] != 0.0 {
		t.Errorf("switched off = %v", sum)
	}
	f.want(http.StatusConflict, "POST", "/vulnerabilities/sync", "x", nil)
	if n := queued(); n != 0 {
		t.Errorf("%d checks queued while switched off", n)
	}
	f.want(http.StatusOK, "PUT", "/vulnerabilities/settings", "x", map[string]any{"enabled": true})
	f.want(http.StatusAccepted, "POST", "/vulnerabilities/sync", "x", nil)
	if n := queued(); n != 1 {
		t.Errorf("%d checks queued, want one for both requests", n)
	}
}
