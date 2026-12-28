package vulns

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

// lists stands in for OSV's bucket and Microsoft's API.
type lists struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string][]byte // path to content
	gets  map[string]int
}

func newLists(t *testing.T) *lists {
	l := &lists{files: map[string][]byte{}, gets: map[string]int{}}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if r.Method == http.MethodGet {
			l.gets[r.URL.Path]++
		}
		b, ok := l.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", fmt.Sprintf(`"%d-%x"`, len(b), b[max(0, len(b)-40):]))
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
	}))
	t.Cleanup(l.Close)
	return l
}

func (l *lists) put(path string, content []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.files[path] = content
}

func (l *lists) reads(path string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gets[path]
}

// archive publishes entries, given as name and JSON in turn.
func (l *lists) archive(t *testing.T, feed string, entries ...string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < len(entries); i += 2 {
		if !strings.HasPrefix(entries[i+1], "broken") && !json.Valid([]byte(entries[i+1])) {
			t.Fatalf("%s is not valid JSON", entries[i])
		}
		w, err := zw.Create(entries[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, entries[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	l.put("/"+feed+"/all.zip", buf.Bytes())
}

func osvJSON(id, ecosystem, pkg, fixed, extra string) string {
	event := ""
	if fixed != "" {
		event = `,{"fixed":"` + fixed + `"}`
	}
	return fmt.Sprintf(`{"id":%q,"published":"2026-01-02T03:04:05Z","details":"About  %s.",%s"affected":[{"package":{"name":%q,"ecosystem":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}%s]}]}]}`,
		id, id, extra, pkg, ecosystem, event)
}

const criticalVector = `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],`

const msrcUpdates = `{"value":[{"ID":"2026-Jan","InitialReleaseDate":"2026-01-13T08:00:00Z","CurrentReleaseDate":"%s"},
	{"ID":"2010-Jan","InitialReleaseDate":"2010-01-13T08:00:00Z","CurrentReleaseDate":"x"}]}`

const msrcJanuary = `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows Server 2022"},{"ProductID":"2","Value":"Windows 11 Version 24H2 for x64-based Systems"},{"ProductID":"3","Value":"Microsoft Office"}]},
"Vulnerability":[
 {"CVE":"CVE-2026-1000","Title":{"Value":"Windows Kernel Elevation of Privilege"},
  "Threats":[{"Type":3,"Description":{"Value":"Important"},"ProductID":["1"]}],
  "CVSSScoreSets":[{"BaseScore":7.8,"ProductID":["1"]},{"BaseScore":9.9,"ProductID":["3"]}],
  "Remediations":[
   {"Type":2,"Description":{"Value":"5070001"},"ProductID":["1"],"FixedBuild":"10.0.20348.3000","SubType":"Security HotpatchUpdate"},
   {"Type":2,"Description":{"Value":"5070002"},"ProductID":["1"],"FixedBuild":"10.0.20348.3100","SubType":"Security Update"},
   {"Type":2,"Description":{"Value":"5070003"},"ProductID":["2"],"FixedBuild":"10.1.26100.500","SubType":"Security Update"},
   {"Type":2,"Description":{"Value":"5070004"},"ProductID":["3"],"FixedBuild":"16.0.1","SubType":"Security Update"}]},
 {"CVE":"ADV260001","Remediations":[{"Type":2,"Description":{"Value":"5070002"},"ProductID":["1"],"FixedBuild":"10.0.20348.3100"}]}]}`

type syncFixture struct {
	t     *testing.T
	d     *database.DB
	lists *lists
	s     *Service
	n     int
}

func newSyncFixture(t *testing.T) *syncFixture {
	f := &syncFixture{t: t, d: pgtest.OpenEmpty(t), lists: newLists(t)}
	f.s = NewService(slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.s.osvBase, f.s.msrc = f.lists.URL, f.lists.URL+"/msrc"
	f.s.now = func() time.Time { return time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC) }
	return f
}

func (f *syncFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.d.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *syncFixture) host(id, os, version, kernel string, pkgs ...installedPackage) {
	f.t.Helper()
	f.exec(`INSERT INTO hosts (id, friendly_name, os_type, os_version, kernel_version, api_id, api_key, updated_at) VALUES ($1, $1, $2, $3, $4, $1, $1, NOW())`, id, os, version, kernel)
	for _, p := range pkgs {
		f.n++
		f.exec(`INSERT INTO packages (id, name, updated_at) VALUES ($1, $1, NOW()) ON CONFLICT DO NOTHING`, p.name)
		f.exec(`INSERT INTO host_packages (id, host_id, package_id, current_version, source_name, source_version) VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''))`,
			fmt.Sprint(f.n), id, p.name, p.version, p.sourceName, p.sourceVersion)
	}
}

// found lists "cve package severity fix note" of a host.
func (f *syncFixture) found(host string) []string {
	f.t.Helper()
	rows, err := f.d.Raw(context.Background(), `SELECT concat_ws(' ', cve, package, severity, COALESCE(fixed_version, '-'), NULLIF(fix_note, '')) FROM host_vulnerabilities WHERE host_id = $1 ORDER BY 1`, host)
	if err != nil {
		f.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *syncFixture) want(host string, want ...string) {
	f.t.Helper()
	if got := f.found(host); !slices.Equal(got, want) {
		f.t.Errorf("%s:\n got %q\nwant %q", host, got, want)
	}
}

func (f *syncFixture) status(host string) string {
	f.t.Helper()
	var s string
	if err := f.d.RawQueryRow(context.Background(), `SELECT status || CASE WHEN incomplete THEN ' incomplete' ELSE '' END FROM host_vulnerability_checks WHERE host_id = $1`, host).Scan(&s); err != nil {
		f.t.Fatal(err)
	}
	return s
}

func TestSync(t *testing.T) {
	f := newSyncFixture(t)
	ctx := context.Background()
	f.lists.archive(t, "Debian",
		"DEBIAN-CVE-2026-0001.json", osvJSON("DEBIAN-CVE-2026-0001", "Debian:12", "openssl", "3.0.16-1", criticalVector+`"upstream":["CVE-2026-0001"],`),
		"DEBIAN-CVE-2026-0002.json", osvJSON("DEBIAN-CVE-2026-0002", "Debian:12", "openssl", "", `"upstream":["CVE-2026-0002"],`),
		"DEBIAN-CVE-2026-0003.json", osvJSON("DEBIAN-CVE-2026-0003", "Debian:11", "sudo", "", criticalVector+`"upstream":["CVE-2026-0003"],`),
		"DEBIAN-CVE-2026-0004.json", osvJSON("DEBIAN-CVE-2026-0004", "Debian:12", "openssl", "", `"withdrawn":"2026-01-03T00:00:00Z","upstream":["CVE-2026-0004"],`),
		"DEBIAN-CVE-2026-0005.json", "broken",
		"OTHER-1.json", osvJSON("OTHER-1", "Debian:12", "openssl", "", `"upstream":["CVE-2026-0009"],`),
	)
	f.lists.archive(t, "Rocky Linux", "RLSA-2026:1.json", osvJSON("RLSA-2026:1", "Rocky Linux:9", "sudo", "0:1.9.5p2-11.el9", `"summary":"Important: sudo security update","upstream":["CVE-2026-0003","CVE-2026-0006"],`))
	f.lists.put("/msrc/updates", fmt.Appendf(nil, msrcUpdates, "r1"))
	f.lists.put("/msrc/cvrf/2026-Jan", []byte(msrcJanuary))
	f.host("deb", "Debian GNU/Linux", "12 (bookworm)", "", installedPackage{name: "libssl3", version: "3.0.15-1", sourceName: "openssl"})
	f.host("old-agent", "Debian GNU/Linux", "12 (bookworm)", "", installedPackage{name: "openssl", version: "3.0.16-1"})
	f.host("rocky", "Rocky Linux", "9.5", "", installedPackage{name: "sudo", version: "1.9.5p2-10.el9_3"})
	f.host("win", "Windows", "Server 2022 (21H2)", "10.0.20348.2762 Build 20348.2762")
	f.host("hotpatched", "Windows", "Server 2022 (21H2)", "10.0.20348.3000 Build 20348.3000")
	f.host("w11", "Windows", "24H2", "10.0.26100.499 Build 26100.499")
	f.host("arch", "Arch Linux", "rolling", "")

	if status, err := f.s.CheckHost(ctx, f.d, "deb"); err != nil || status != StatusPending {
		t.Fatalf("before the first sync: %q, %v", status, err)
	}
	if err := f.s.Sync(ctx, f.d); err != nil {
		t.Fatal(err)
	}
	f.want("deb", "CVE-2026-0001 openssl critical 3.0.16-1", "CVE-2026-0002 openssl unknown -")
	f.want("old-agent", "CVE-2026-0002 openssl unknown -")
	// Rocky rates advisories, Debian's list rates the CVE.
	f.want("rocky", "CVE-2026-0003 sudo critical 0:1.9.5p2-11.el9", "CVE-2026-0006 sudo high 0:1.9.5p2-11.el9")
	f.want("win", "CVE-2026-1000 Windows high 10.0.20348.3000 KB5070002")
	f.want("hotpatched")
	f.want("w11", "CVE-2026-1000 Windows high 10.0.26100.500 KB5070003")
	for host, want := range map[string]string{"deb": "ok", "old-agent": "ok incomplete", "rocky": "ok", "win": "ok", "arch": "unsupported"} {
		if got := f.status(host); got != want {
			t.Errorf("status of %s = %s, want %s", host, got, want)
		}
	}
	var summary string
	if err := f.d.RawQueryRow(ctx, `SELECT summary FROM vuln_cves WHERE cve = 'CVE-2026-0003'`).Scan(&summary); err != nil || summary != "About DEBIAN-CVE-2026-0003." {
		t.Errorf("summary = %q, %v", summary, err)
	}

	// Nothing changed, so nothing is downloaded again.
	debian, january := f.lists.reads("/Debian/all.zip"), f.lists.reads("/msrc/cvrf/2026-Jan")
	f.s.now = func() time.Time { return time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC) }
	if err := f.s.Sync(ctx, f.d); err != nil {
		t.Fatal(err)
	}
	if f.lists.reads("/Debian/all.zip") != debian || f.lists.reads("/msrc/cvrf/2026-Jan") != january {
		t.Error("an unchanged list was downloaded again")
	}

	// A new entry shows up with its own date, the old ones keep theirs. A list that fails keeps its state.
	f.lists.archive(t, "Debian",
		"DEBIAN-CVE-2026-0002.json", osvJSON("DEBIAN-CVE-2026-0002", "Debian:12", "openssl", "3.0.17-1", `"upstream":["CVE-2026-0002"],`),
		"DEBIAN-CVE-2026-0007.json", osvJSON("DEBIAN-CVE-2026-0007", "Debian:12", "openssl", "", `"upstream":["CVE-2026-0007"],`))
	f.lists.mu.Lock()
	delete(f.lists.files, "/Rocky Linux/all.zip")
	f.lists.mu.Unlock()
	if err := f.s.Sync(ctx, f.d); err == nil || !strings.Contains(err.Error(), "Rocky Linux") {
		t.Errorf("error = %v", err)
	}
	f.want("deb", "CVE-2026-0002 openssl unknown 3.0.17-1", "CVE-2026-0007 openssl unknown -")
	f.want("rocky", "CVE-2026-0003 sudo critical 0:1.9.5p2-11.el9", "CVE-2026-0006 sudo high 0:1.9.5p2-11.el9")
	var firstSeen, lastError string
	if err := f.d.RawQueryRow(ctx, `SELECT string_agg(to_char(first_seen_at, 'DD'), ' ' ORDER BY cve), (SELECT last_error FROM vuln_settings) FROM host_vulnerabilities WHERE host_id = 'deb'`).Scan(&firstSeen, &lastError); err != nil {
		t.Fatal(err)
	}
	if firstSeen != "01 02" || !strings.Contains(lastError, "Rocky Linux") {
		t.Errorf("first seen = %q, last error = %q", firstSeen, lastError)
	}

	// An update closes it with the next report, without another download.
	f.exec(`UPDATE host_packages SET current_version = '3.0.17-1' WHERE host_id = 'deb'`)
	if status, err := f.s.CheckHost(ctx, f.d, "deb"); err != nil || status != StatusOK {
		t.Fatalf("%q, %v", status, err)
	}
	f.want("deb", "CVE-2026-0007 openssl unknown -")

	// The lists of an operating system no host has are removed.
	f.exec(`DELETE FROM hosts WHERE os_type IN ('Windows', 'Rocky Linux')`)
	if err := f.s.Sync(ctx, f.d); err != nil {
		t.Fatal(err)
	}
	var feeds string
	if err := f.d.RawQueryRow(ctx, `SELECT string_agg(feed, ',') FROM vuln_feeds`).Scan(&feeds); err != nil || feeds != "Debian" {
		t.Errorf("feeds = %q, %v", feeds, err)
	}
}

func TestSyncSwitchedOff(t *testing.T) {
	f := newSyncFixture(t)
	f.host("deb", "Debian GNU/Linux", "12", "")
	f.exec(`UPDATE vuln_settings SET enabled = false`)
	if err := f.s.Sync(context.Background(), f.d); err != nil {
		t.Fatal(err)
	}
	if status, err := f.s.CheckHost(context.Background(), f.d, "deb"); err != nil || status != "" {
		t.Errorf("check = %q, %v", status, err)
	}
	if n := f.lists.reads("/Debian/all.zip"); n != 0 {
		t.Errorf("%d downloads while switched off", n)
	}
}

func TestOSVReadStopsWhenListIsReplaced(t *testing.T) {
	l := newLists(t)
	l.archive(t, "Debian", "DSA-1.json", `{}`)
	a, err := openOSV(context.Background(), l.Client(), l.URL, "Debian")
	if err != nil {
		t.Fatal(err)
	}
	a.backoff = 0
	l.archive(t, "Debian", "DSA-1.json", `{"id":"DSA-1"}`)
	if _, err := a.read("Debian", nil, nil); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Errorf("error = %v", err)
	}
}
