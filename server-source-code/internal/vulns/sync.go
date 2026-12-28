package vulns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Outcomes of the last check of a host.
const (
	StatusOK          = "ok"
	StatusPending     = "pending"     // its list is not downloaded yet
	StatusUnsupported = "unsupported" // there is no list for its operating system
)

// syncLock keeps two syncs of one database from storing a feed twice.
const syncLock = 0x76756c6e

// Service downloads the lists and checks hosts against them.
type Service struct {
	client  *http.Client
	osvBase string
	msrc    string
	log     *slog.Logger
	now     func() time.Time
}

// NewService creates the service.
func NewService(log *slog.Logger) *Service {
	return &Service{client: &http.Client{Timeout: 5 * time.Minute}, osvBase: osvBucket, msrc: msrcBase, log: log, now: time.Now}
}

type hostRow struct {
	id, osType, osVersion, kernel string
}

func (h hostRow) platform() (platform, bool) { return platformOf(h.osType, h.osVersion, h.kernel) }

func listHosts(ctx context.Context, d *database.DB, id string) ([]hostRow, error) {
	rows, err := d.Raw(ctx, `SELECT id, os_type, os_version, COALESCE(kernel_version, '') FROM hosts WHERE $1 = '' OR id = $1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (h hostRow, err error) {
		return h, r.Scan(&h.id, &h.osType, &h.osVersion, &h.kernel)
	})
}

// Enabled reports whether the vulnerability check is switched on.
func Enabled(ctx context.Context, d *database.DB) (bool, error) {
	var on bool
	err := d.RawQueryRow(ctx, `SELECT enabled FROM vuln_settings WHERE id = 1`).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// Sync downloads what changed in the lists the hosts need and then checks every host. A list
// that fails keeps its last state, and the others still go through.
func (s *Service) Sync(ctx context.Context, d *database.DB) error {
	on, err := Enabled(ctx, d)
	if err != nil || !on {
		return err
	}
	if _, err := d.Exec(ctx, `UPDATE vuln_settings SET last_started_at = $1 WHERE id = 1`, pgtime.From(s.now())); err != nil {
		return err
	}
	err = errors.Join(s.syncFeeds(ctx, d), s.checkAll(ctx, d))
	now, message := pgtime.From(s.now()), ""
	if err != nil {
		message = err.Error()
	}
	// Not ctx: a sync that ran into its time limit still has to say so.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, saveErr := d.Exec(saveCtx, `UPDATE vuln_settings SET last_finished_at = $1, last_error = NULLIF($2::text, ''),
		last_success_at = CASE WHEN $2::text = '' THEN $1 ELSE last_success_at END WHERE id = 1`, now, message)
	return errors.Join(err, saveErr)
}

func (s *Service) syncFeeds(ctx context.Context, d *database.DB) error {
	hosts, err := listHosts(ctx, d, "")
	if err != nil {
		return err
	}
	needed := map[string][]string{}
	for _, h := range hosts {
		if p, ok := h.platform(); ok && !slices.Contains(needed[p.feed], p.release) {
			needed[p.feed] = append(needed[p.feed], p.release)
		}
	}
	var errs []error
	changed := false
	for _, feed := range slices.Sorted(maps.Keys(needed)) {
		releases := slices.Sorted(slices.Values(needed[feed]))
		switch feed {
		case feedWindows:
			err = s.syncWindows(ctx, d, releases)
		case feedDebian:
			continue
		default:
			var updated bool
			updated, err = s.syncOSV(ctx, d, feed, releases, nil, false)
			changed = changed || updated
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", feed, err))
		}
	}
	// Debian's list comes last. It rates and describes nearly every CVE in Linux software, and
	// the lists of the RPM distributions do not.
	unrated, err := unratedCVEs(ctx, d)
	if err != nil {
		errs = append(errs, err)
	}
	if debian := slices.Sorted(slices.Values(needed[feedDebian])); len(debian) > 0 || len(unrated) > 0 {
		if _, err := s.syncOSV(ctx, d, feedDebian, debian, unrated, changed && len(unrated) > 0); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", feedDebian, err))
		}
	}
	errs = append(errs, dropUnusedFeeds(ctx, d, needed))
	return errors.Join(errs...)
}

func unratedCVEs(ctx context.Context, d *database.DB) (map[string]bool, error) {
	rows, err := d.Raw(ctx, `SELECT DISTINCT u.cve FROM vuln_advisories a, unnest(a.cves) AS u(cve)
		WHERE a.feed NOT IN ('Debian', 'Ubuntu', 'Alpine') AND a.feed NOT LIKE 'Windows%'
		  AND NOT EXISTS (SELECT 1 FROM vuln_cves c WHERE c.cve = u.cve AND c.cvss IS NOT NULL)`)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	return wanted, err
}

func dropUnusedFeeds(ctx context.Context, d *database.DB, needed map[string][]string) error {
	rows, err := d.Raw(ctx, `SELECT feed FROM vuln_feeds`)
	if err != nil {
		return err
	}
	feeds, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, feed := range feeds {
		name, _, _ := strings.Cut(feed, "/")
		if _, used := needed[name]; used || feed == feedDebian {
			continue
		}
		if err := replaceFeed(ctx, d, feed, "", nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// feedState returns the stored revision, or "" when the feed was not read for these releases.
func feedState(ctx context.Context, d *database.DB, feed string, releases []string) (string, error) {
	var revision string
	var have []string
	err := d.RawQueryRow(ctx, `SELECT revision, releases FROM vuln_feeds WHERE feed = $1`, feed).Scan(&revision, &have)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, r := range releases {
		if !slices.Contains(have, r) {
			return "", nil
		}
	}
	return revision, nil
}

// syncOSV reads the list again when it changed, or in any case with force.
func (s *Service) syncOSV(ctx context.Context, d *database.DB, feed string, releases []string, wanted map[string]bool, force bool) (updated bool, err error) {
	archive, err := openOSV(ctx, s.client, s.osvBase, feed)
	if err != nil {
		return false, err
	}
	have, err := feedState(ctx, d, feed, releases)
	if err != nil || (have == archive.etag && !force) {
		return false, err
	}
	start := time.Now()
	data, err := archive.read(feed, releases, wanted)
	if err != nil {
		return false, err
	}
	if len(data.advisories) == 0 && len(releases) > 0 {
		s.log.Warn("vulnerabilities: the list has nothing for these releases", "feed", feed, "releases", releases)
	}
	if err := replaceFeed(ctx, d, feed, archive.etag, releases, data); err != nil {
		return false, err
	}
	s.log.Info("vulnerabilities: list updated", "feed", feed, "releases", releases,
		"advisories", len(data.advisories), "duration_ms", time.Since(start).Milliseconds())
	return true, nil
}

func (s *Service) syncWindows(ctx context.Context, d *database.DB, releases []string) error {
	months, err := msrcRecentMonths(ctx, s.client, s.msrc, s.now())
	if err != nil {
		return err
	}
	for _, m := range months {
		feed := feedWindows + "/" + m.ID
		have, err := feedState(ctx, d, feed, releases)
		if err != nil {
			return err
		}
		if m.Revised != "" && have == m.Revised {
			continue
		}
		data, err := msrcRead(ctx, s.client, s.msrc, m, releases)
		if err != nil {
			return fmt.Errorf("%s: %w", m.ID, err)
		}
		if err := replaceFeed(ctx, d, feed, m.Revised, releases, data); err != nil {
			return err
		}
		s.log.Info("vulnerabilities: list updated", "feed", feed, "advisories", len(data.advisories))
	}
	return nil
}

// replaceFeed swaps everything a feed said for data, or removes the feed when data is nil.
func replaceFeed(ctx context.Context, d *database.DB, feed, revision string, releases []string, data *feedData) error {
	tx, err := d.BeginLong(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, syncLock); err != nil {
		return err
	}
	for _, table := range []string{"vuln_advisories", "vuln_source_packages", "vuln_feeds"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE feed = $1`, feed); err != nil {
			return err
		}
	}
	if data != nil {
		if err := insertFeed(ctx, tx, feed, data); err != nil {
			return err
		}
		if releases == nil {
			releases = []string{}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO vuln_feeds (feed, revision, releases, synced_at) VALUES ($1, $2, $3, NOW())`, feed, revision, releases); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func insertFeed(ctx context.Context, tx pgx.Tx, feed string, data *feedData) error {
	var first int64
	if err := tx.QueryRow(ctx, `SELECT setval(s, nextval(s) + $1) - $1 FROM pg_get_serial_sequence('vuln_advisories', 'id') AS s`,
		int64(len(data.advisories))).Scan(&first); err != nil {
		return err
	}
	var ranges [][]any
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_advisories"}, []string{"id", "feed", "name", "cves", "severity", "fix_note"},
		pgx.CopyFromSlice(len(data.advisories), func(i int) ([]any, error) {
			a, id := &data.advisories[i], first+int64(i)
			for _, r := range a.ranges {
				ranges = append(ranges, []any{id, r.release, r.pkg, textOrNull(r.introduced), textOrNull(r.fixed)})
			}
			return []any{id, feed, a.name, a.cves, a.severity, a.fixNote}, nil
		})); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_ranges"}, []string{"advisory_id", "release", "package", "introduced", "fixed"},
		pgx.CopyFromRows(ranges)); err != nil {
		return err
	}
	sources := make([][]any, 0, len(data.sources))
	for b, source := range data.sources {
		sources = append(sources, []any{feed, b.release, b.name, source})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_source_packages"}, []string{"feed", "release", "package", "source"},
		pgx.CopyFromRows(sources)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE new_cves (LIKE vuln_cves INCLUDING DEFAULTS) ON COMMIT DROP`); err != nil {
		return err
	}
	cves := make([][]any, 0, len(data.cves))
	for id, c := range data.cves {
		cves = append(cves, []any{id, c.severity, floatOrNull(c.score), c.summary, pgtype.Timestamp{Time: c.published.UTC(), Valid: !c.published.IsZero()}})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"new_cves"}, []string{"cve", "severity", "cvss", "summary", "published_at"}, pgx.CopyFromRows(cves)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO vuln_cves AS c SELECT * FROM new_cves
		ON CONFLICT (cve) DO UPDATE SET
			severity = CASE WHEN EXCLUDED.cvss IS NOT NULL OR c.cvss IS NULL THEN EXCLUDED.severity ELSE c.severity END,
			cvss = COALESCE(EXCLUDED.cvss, c.cvss),
			summary = COALESCE(NULLIF(EXCLUDED.summary, ''), c.summary),
			published_at = COALESCE(EXCLUDED.published_at, c.published_at)`)
	return err
}

func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func floatOrNull(f *float64) any {
	if f == nil {
		return nil
	}
	return float32(*f)
}

func (s *Service) checkAll(ctx context.Context, d *database.DB) error {
	hosts, err := listHosts(ctx, d, "")
	if err != nil {
		return err
	}
	var errs []error
	for _, h := range hosts {
		if _, err := s.check(ctx, d, h); err != nil {
			errs = append(errs, fmt.Errorf("check host %s: %w", h.id, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// CheckHost checks one host against the stored lists. It returns StatusPending when the list
// for the host's operating system has to be downloaded first.
func (s *Service) CheckHost(ctx context.Context, d *database.DB, hostID string) (string, error) {
	on, err := Enabled(ctx, d)
	if err != nil || !on {
		return "", err
	}
	hosts, err := listHosts(ctx, d, hostID)
	if err != nil || len(hosts) == 0 {
		return "", err
	}
	return s.check(ctx, d, hosts[0])
}

func (s *Service) check(ctx context.Context, d *database.DB, row hostRow) (string, error) {
	p, ok := row.platform()
	if !ok {
		return StatusUnsupported, saveCheck(ctx, d, row.id, StatusUnsupported, "", false, nil, s.now())
	}
	var ready bool
	if err := d.RawQueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vuln_feeds WHERE (feed = $1 OR feed LIKE $1 || '/%') AND $2 = ANY(releases))`,
		p.feed, p.release).Scan(&ready); err != nil {
		return "", err
	}
	if !ready {
		return StatusPending, saveCheck(ctx, d, row.id, StatusPending, p.release, false, nil, s.now())
	}
	h := host{platform: p, kernel: row.kernel}
	sources := map[string]string{}
	incomplete := false
	if p.scheme != schemeWindows {
		var err error
		if h.packages, err = listPackages(ctx, d, row.id); err != nil {
			return "", err
		}
		// Without the source packages, those with another name than their source are missed.
		h.knowsSources = slices.ContainsFunc(h.packages, func(p installedPackage) bool { return p.sourceName != "" })
		incomplete = p.scheme != schemeRPM && len(h.packages) > 0 && !h.knowsSources
		if sources, err = listSources(ctx, d, p.release, h.packages); err != nil {
			return "", err
		}
	}
	targets := h.targets(sources)
	keys := make([]string, len(targets))
	for i, t := range targets {
		keys[i] = t.key
	}
	ranges, err := listRanges(ctx, d, p.release, keys)
	if err != nil {
		return "", err
	}
	return StatusOK, saveCheck(ctx, d, row.id, StatusOK, p.release, incomplete, h.match(targets, ranges), s.now())
}

func listPackages(ctx context.Context, d *database.DB, hostID string) ([]installedPackage, error) {
	rows, err := d.Raw(ctx, `SELECT p.name, hp.current_version, COALESCE(hp.source_name, ''), COALESCE(hp.source_version, '')
		FROM host_packages hp JOIN packages p ON p.id = hp.package_id WHERE hp.host_id = $1 ORDER BY p.name`, hostID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (p installedPackage, err error) {
		return p, r.Scan(&p.name, &p.version, &p.sourceName, &p.sourceVersion)
	})
}

func listSources(ctx context.Context, d *database.DB, release string, pkgs []installedPackage) (map[string]string, error) {
	names := make([]string, len(pkgs))
	for i, p := range pkgs {
		names[i] = p.name
	}
	rows, err := d.Raw(ctx, `SELECT package, source FROM vuln_source_packages WHERE release = $1 AND package = ANY($2)`, release, names)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var name, source string
	_, err = pgx.ForEachRow(rows, []any{&name, &source}, func() error {
		out[name] = source
		return nil
	})
	return out, err
}

func listRanges(ctx context.Context, d *database.DB, release string, keys []string) (map[string][]affectedRange, error) {
	rows, err := d.Raw(ctx, `SELECT r.package, COALESCE(r.introduced, ''), COALESCE(r.fixed, ''), a.name, a.severity, a.fix_note, a.cves
		FROM vuln_ranges r JOIN vuln_advisories a ON a.id = r.advisory_id
		WHERE r.release = $1 AND r.package = ANY($2) ORDER BY a.name`, release, keys)
	if err != nil {
		return nil, err
	}
	out := map[string][]affectedRange{}
	defer rows.Close()
	for rows.Next() {
		var r affectedRange
		if err := rows.Scan(&r.pkg, &r.introduced, &r.fixed, &r.advisory, &r.severity, &r.fixNote, &r.cves); err != nil {
			return nil, err
		}
		out[r.pkg] = append(out[r.pkg], r)
	}
	return out, rows.Err()
}

func saveCheck(ctx context.Context, d *database.DB, hostID, status, release string, incomplete bool, found []finding, now time.Time) error {
	tx, err := d.BeginLong(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var locked string
	if err := tx.QueryRow(ctx, `SELECT id FROM hosts WHERE id = $1 FOR UPDATE`, hostID).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // deleted meanwhile
		}
		return err
	}
	type key struct{ cve, pkg string }
	seen := map[key]pgtype.Timestamp{}
	rows, err := tx.Query(ctx, `DELETE FROM host_vulnerabilities WHERE host_id = $1 RETURNING cve, package, first_seen_at`, hostID)
	if err != nil {
		return err
	}
	var k key
	var at pgtype.Timestamp
	if _, err := pgx.ForEachRow(rows, []any{&k.cve, &k.pkg, &at}, func() error {
		seen[k] = at
		return nil
	}); err != nil {
		return err
	}
	ids := make([]string, len(found))
	for i, f := range found {
		ids[i] = f.cve
	}
	type rating struct {
		severity string
		cvss     *float32
	}
	ratings := map[string]rating{}
	rows, err = tx.Query(ctx, `SELECT cve, severity, cvss FROM vuln_cves WHERE cve = ANY($1)`, ids)
	if err != nil {
		return err
	}
	var id string
	var r rating
	if _, err := pgx.ForEachRow(rows, []any{&id, &r.severity, &r.cvss}, func() error {
		ratings[id] = r
		return nil
	}); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"host_vulnerabilities"},
		[]string{"host_id", "cve", "package", "packages", "installed_version", "fixed_version", "fix_note", "restart_fixes", "advisory", "severity", "severity_rank", "cvss", "first_seen_at"},
		pgx.CopyFromSlice(len(found), func(i int) ([]any, error) {
			f := &found[i]
			r := ratings[f.cve]
			if r.severity == "" || r.severity == SeverityUnknown {
				r.severity = f.severity
			}
			if r.severity == "" {
				r.severity = SeverityUnknown
			}
			first, ok := seen[key{f.cve, f.pkg}]
			if !ok {
				first = pgtime.From(now)
			}
			return []any{hostID, f.cve, f.pkg, f.packages, f.installed, textOrNull(f.fixed), f.fixNote, f.restartFixes, f.advisory, r.severity, severityRanks[r.severity], r.cvss, first}, nil
		})); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO host_vulnerability_checks (host_id, status, release, incomplete, checked_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (host_id) DO UPDATE SET status = EXCLUDED.status, release = EXCLUDED.release, incomplete = EXCLUDED.incomplete, checked_at = EXCLUDED.checked_at`,
		hostID, status, release, incomplete, pgtime.From(now)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
