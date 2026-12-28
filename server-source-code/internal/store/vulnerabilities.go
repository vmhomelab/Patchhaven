package store

import (
	"context"
	"errors"
	"strconv"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// VulnerabilitiesStore reads the known vulnerabilities of the hosts, which package vulns finds.
type VulnerabilitiesStore struct {
	db database.DBProvider
}

// NewVulnerabilitiesStore creates the store.
func NewVulnerabilitiesStore(db database.DBProvider) *VulnerabilitiesStore {
	return &VulnerabilitiesStore{db: db}
}

// VulnerabilityFilters narrow the lists. Zero values do not filter.
type VulnerabilityFilters struct {
	Search   string // CVE, package or host
	HostID   string
	Severity string
	Fix      string // "available" or "none"
}

// VulnerabilityCounts counts distinct CVEs by severity.
type VulnerabilityCounts struct {
	Total    int64 `json:"total"`
	Critical int64 `json:"critical"`
	High     int64 `json:"high"`
	Medium   int64 `json:"medium"`
	Low      int64 `json:"low"`
	Unknown  int64 `json:"unknown"`
	Fixable  int64 `json:"fixable"`
}

const vulnerabilityCounts = `COUNT(DISTINCT v.cve),
	COUNT(DISTINCT v.cve) FILTER (WHERE v.severity = 'critical'), COUNT(DISTINCT v.cve) FILTER (WHERE v.severity = 'high'),
	COUNT(DISTINCT v.cve) FILTER (WHERE v.severity = 'medium'), COUNT(DISTINCT v.cve) FILTER (WHERE v.severity = 'low'),
	COUNT(DISTINCT v.cve) FILTER (WHERE v.severity = 'unknown'), COUNT(DISTINCT v.cve) FILTER (WHERE v.fixed_version IS NOT NULL)`

func (c *VulnerabilityCounts) fields() []any {
	return []any{&c.Total, &c.Critical, &c.High, &c.Medium, &c.Low, &c.Unknown, &c.Fixable}
}

// VulnerabilityStatus is the state of the check as a whole.
type VulnerabilityStatus struct {
	Enabled        bool
	LastStartedAt  pgtype.Timestamp
	LastFinishedAt pgtype.Timestamp
	LastSuccessAt  pgtype.Timestamp
	LastError      *string
}

// Status returns the settings row.
func (s *VulnerabilitiesStore) Status(ctx context.Context) (st VulnerabilityStatus, err error) {
	err = s.db.DB(ctx).RawQueryRow(ctx, `SELECT enabled, last_started_at, last_finished_at, last_success_at, last_error FROM vuln_settings WHERE id = 1`).
		Scan(&st.Enabled, &st.LastStartedAt, &st.LastFinishedAt, &st.LastSuccessAt, &st.LastError)
	return st, err
}

// SetEnabled switches the check on or off. Switching it off removes what it found.
func (s *VulnerabilitiesStore) SetEnabled(ctx context.Context, on bool) error {
	tx, err := s.db.DB(ctx).BeginLong(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO vuln_settings (id, enabled) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled`, on); err != nil {
		return err
	}
	if !on {
		for _, table := range []string{"host_vulnerabilities", "host_vulnerability_checks"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

// Counts counts what is open on all hosts, and the hosts it is open on.
func (s *VulnerabilitiesStore) Counts(ctx context.Context) (c VulnerabilityCounts, hosts int64, err error) {
	err = s.db.DB(ctx).RawQueryRow(ctx, `SELECT `+vulnerabilityCounts+`, COUNT(DISTINCT v.host_id) FROM host_vulnerabilities v`).
		Scan(append(c.fields(), &hosts)...)
	return c, hosts, err
}

func vulnerabilityWhere(f VulnerabilityFilters) (string, []any) {
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	where := " WHERE true"
	if f.Search != "" {
		p := arg("%" + likeEscaper.Replace(f.Search) + "%")
		where += " AND (v.cve ILIKE " + p + " OR v.package ILIKE " + p + " OR array_to_string(v.packages, ' ') ILIKE " + p + " OR h.friendly_name ILIKE " + p + " OR h.hostname ILIKE " + p + ")"
	}
	if f.HostID != "" {
		where += " AND v.host_id = " + arg(f.HostID)
	}
	if f.Severity != "" {
		where += " AND v.severity = " + arg(f.Severity)
	}
	switch f.Fix {
	case "available":
		where += " AND v.fixed_version IS NOT NULL"
	case "none":
		where += " AND v.fixed_version IS NULL"
	}
	return where, args
}

// Vulnerability is one CVE and how many of the matching hosts it is open on.
type Vulnerability struct {
	CVE          string
	Severity     string
	CVSS         *float32
	Summary      *string
	PublishedAt  pgtype.Timestamp
	FirstSeenAt  pgtype.Timestamp
	Packages     []string
	Hosts        int64
	FixableHosts int64
}

// vulnerabilitySortColumn whitelists what may be interpolated into ORDER BY.
var vulnerabilitySortColumn = map[string]string{
	"severity":  "MAX(v.severity_rank)",
	"cve":       "v.cve",
	"published": "MAX(c.published_at)",
	"firstSeen": "MIN(v.first_seen_at)",
	"hosts":     "COUNT(DISTINCT v.host_id)",
}

// List returns one page of the open CVEs and how many there are in total.
func (s *VulnerabilitiesStore) List(ctx context.Context, f VulnerabilityFilters, sortKey string, desc bool, limit, offset int) ([]Vulnerability, int64, error) {
	where, args := vulnerabilityWhere(f)
	const from = ` FROM host_vulnerabilities v JOIN hosts h ON h.id = v.host_id`
	d := s.db.DB(ctx)
	var total int64
	if err := d.RawQueryRow(ctx, `SELECT COUNT(DISTINCT v.cve)`+from+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	col, ok := vulnerabilitySortColumn[sortKey]
	if !ok {
		col, desc = vulnerabilitySortColumn["severity"], true
	}
	dir := " ASC"
	if desc {
		dir = " DESC"
	}
	args = append(args, limit, offset)
	n := len(args)
	rows, err := d.Raw(ctx, `SELECT v.cve, (array_agg(v.severity ORDER BY v.severity_rank DESC))[1], MAX(v.cvss), MAX(c.summary), MAX(c.published_at),
		MIN(v.first_seen_at), array_agg(DISTINCT v.package), COUNT(DISTINCT v.host_id),
		COUNT(DISTINCT v.host_id) FILTER (WHERE v.fixed_version IS NOT NULL)`+from+`
		LEFT JOIN vuln_cves c ON c.cve = v.cve`+where+`
		GROUP BY v.cve ORDER BY `+col+dir+` NULLS LAST, MAX(v.cvss) DESC NULLS LAST, v.cve DESC
		LIMIT $`+strconv.Itoa(n-1)+` OFFSET $`+strconv.Itoa(n), args...)
	if err != nil {
		return nil, 0, err
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (i Vulnerability, err error) {
		return i, r.Scan(&i.CVE, &i.Severity, &i.CVSS, &i.Summary, &i.PublishedAt, &i.FirstSeenAt, &i.Packages, &i.Hosts, &i.FixableHosts)
	})
	return items, total, err
}

// HostVulnerability is a CVE in one package of one host.
type HostVulnerability struct {
	HostID           string
	HostName         string
	OSType           string
	Package          string
	Packages         []string
	InstalledVersion string
	FixedVersion     *string
	FixNote          string
	RestartFixes     bool
	Advisory         string
	FirstSeenAt      pgtype.Timestamp
}

// Occurrences lists where a CVE is open, on one host or on all.
func (s *VulnerabilitiesStore) Occurrences(ctx context.Context, cve, hostID string) ([]HostVulnerability, error) {
	rows, err := s.db.DB(ctx).Raw(ctx, `SELECT h.id, h.friendly_name, h.os_type, v.package, v.packages, v.installed_version, v.fixed_version,
		v.fix_note, v.restart_fixes, v.advisory, v.first_seen_at
		FROM host_vulnerabilities v JOIN hosts h ON h.id = v.host_id
		WHERE v.cve = $1 AND ($2 = '' OR v.host_id = $2) ORDER BY h.friendly_name, h.id, v.package`, cve, hostID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (i HostVulnerability, err error) {
		return i, r.Scan(&i.HostID, &i.HostName, &i.OSType, &i.Package, &i.Packages, &i.InstalledVersion, &i.FixedVersion,
			&i.FixNote, &i.RestartFixes, &i.Advisory, &i.FirstSeenAt)
	})
}

// HostVulnerabilities sums up one host. Status is nil before its first check.
type HostVulnerabilities struct {
	HostID     string
	HostName   string
	OSType     string
	OSVersion  string
	Status     *string
	Incomplete bool
	CheckedAt  pgtype.Timestamp
	Counts     VulnerabilityCounts
}

const hostVulnerabilitiesSelect = `SELECT h.id, h.friendly_name, h.os_type, h.os_version, k.status, COALESCE(k.incomplete, false), k.checked_at, ` + vulnerabilityCounts + `
	FROM hosts h
	LEFT JOIN host_vulnerability_checks k ON k.host_id = h.id
	LEFT JOIN host_vulnerabilities v ON v.host_id = h.id`

func scanHostVulnerabilities(r pgx.Row) (i HostVulnerabilities, err error) {
	return i, r.Scan(append([]any{&i.HostID, &i.HostName, &i.OSType, &i.OSVersion, &i.Status, &i.Incomplete, &i.CheckedAt}, i.Counts.fields()...)...)
}

var hostVulnerabilitySortColumn = map[string]string{
	"severity": "(COUNT(DISTINCT v.cve) FILTER (WHERE v.severity = 'critical'))",
	"host":     "h.friendly_name",
	"total":    "COUNT(DISTINCT v.cve)",
	"fixable":  "(COUNT(DISTINCT v.cve) FILTER (WHERE v.fixed_version IS NOT NULL))",
}

// Hosts returns one page of all hosts with their counts.
func (s *VulnerabilitiesStore) Hosts(ctx context.Context, search, sortKey string, desc bool, limit, offset int) ([]HostVulnerabilities, int64, error) {
	pattern := "%" + likeEscaper.Replace(search) + "%"
	const where = ` WHERE (h.friendly_name ILIKE $1 OR h.hostname ILIKE $1 OR h.os_type ILIKE $1)`
	d := s.db.DB(ctx)
	var total int64
	if err := d.RawQueryRow(ctx, `SELECT COUNT(*) FROM hosts h`+where, pattern).Scan(&total); err != nil {
		return nil, 0, err
	}
	col, ok := hostVulnerabilitySortColumn[sortKey]
	if !ok {
		col, desc = hostVulnerabilitySortColumn["severity"], true
	}
	dir := " ASC"
	if desc {
		dir = " DESC"
	}
	rows, err := d.Raw(ctx, hostVulnerabilitiesSelect+where+`
		GROUP BY h.id, k.host_id ORDER BY `+col+dir+`, COUNT(DISTINCT v.cve) FILTER (WHERE v.severity = 'high') DESC, COUNT(DISTINCT v.cve) DESC, h.friendly_name, h.id
		LIMIT $2 OFFSET $3`, pattern, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (HostVulnerabilities, error) { return scanHostVulnerabilities(r) })
	return items, total, err
}

// Host sums up one host, or returns nil when there is no such host.
func (s *VulnerabilitiesStore) Host(ctx context.Context, hostID string) (*HostVulnerabilities, error) {
	i, err := scanHostVulnerabilities(s.db.DB(ctx).RawQueryRow(ctx, hostVulnerabilitiesSelect+` WHERE h.id = $1 GROUP BY h.id, k.host_id`, hostID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &i, err
}
