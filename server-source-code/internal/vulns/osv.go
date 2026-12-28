package vulns

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	osvBucket       = "https://osv-vulnerabilities.storage.googleapis.com"
	osvChunkSize    = 4 << 20
	osvMaxEntrySize = 64 << 20
	maxSummary      = 600
)

// advisory is one entry of a feed: these CVEs affect these package versions.
type advisory struct {
	name     string
	cves     []string
	severity string // of the advisory, for CVEs without a rating of their own
	fixNote  string // the subscription the fix needs, or the KB number of a Windows update
	ranges   []versionRange
}

type versionRange struct {
	release, pkg      string
	introduced, fixed string // empty when open
}

type cveInfo struct {
	severity  string
	score     *float64
	summary   string
	published time.Time
}

type binaryPackage struct{ release, name string }

// feedData is what one feed says about the wanted releases.
type feedData struct {
	advisories []advisory
	sources    map[binaryPackage]string
	cves       map[string]cveInfo
}

func newFeedData() *feedData {
	return &feedData{sources: map[binaryPackage]string{}, cves: map[string]cveInfo{}}
}

func (d *feedData) addCVE(id string, info cveInfo) {
	if old, ok := d.cves[id]; ok {
		if info.score == nil {
			info.score, info.severity = old.score, old.severity
		}
		if info.summary == "" {
			info.summary = old.summary
		}
		if info.published.IsZero() {
			info.published = old.published
		}
	}
	d.cves[id] = info
}

// osvArchive reads a zip in OSV's bucket piece by piece. The Ubuntu one is about 1 GB, of
// which only the security notices at its end are needed.
type osvArchive struct {
	ctx    context.Context
	client *http.Client
	url    string
	etag   string
	size   int64

	chunk   int64 // index of the loaded chunk, -1 for none
	data    []byte
	backoff time.Duration
}

func openOSV(ctx context.Context, client *http.Client, bucket, feed string) (*osvArchive, error) {
	a := &osvArchive{ctx: ctx, client: client, url: bucket + "/" + url.PathEscape(feed) + "/all.zip", chunk: -1, backoff: time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, a.url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s list: HTTP %d", feed, res.StatusCode)
	}
	a.etag, a.size = res.Header.Get("ETag"), res.ContentLength
	if a.etag == "" || a.size <= 0 {
		return nil, fmt.Errorf("%s list: the answer has no ETag or size", feed)
	}
	return a, nil
}

// ReadAt implements io.ReaderAt for archive/zip. It is not safe for concurrent use.
func (a *osvArchive) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off >= a.size {
			return n, io.EOF
		}
		if i := off / osvChunkSize; i != a.chunk {
			if err := a.load(i); err != nil {
				return n, err
			}
		}
		c := copy(p[n:], a.data[off-a.chunk*osvChunkSize:])
		n += c
		off += int64(c)
	}
	return n, nil
}

func (a *osvArchive) load(i int64) error {
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-a.ctx.Done():
				return a.ctx.Err()
			case <-time.After(a.backoff * time.Duration(attempt)):
			}
		}
		var data []byte
		if data, err = a.fetch(i); err == nil {
			a.chunk, a.data = i, data
			return nil
		}
		if errors.Is(err, errOSVChanged) {
			return err
		}
	}
	return err
}

var errOSVChanged = errors.New("the list was replaced while it was read")

func (a *osvArchive) fetch(i int64) ([]byte, error) {
	start := i * osvChunkSize
	end := min(start+osvChunkSize, a.size) - 1
	req, err := http.NewRequestWithContext(a.ctx, http.MethodGet, a.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	req.Header.Set("If-Match", a.etag)
	res, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusPartialContent:
	case http.StatusPreconditionFailed:
		return nil, errOSVChanged
	default:
		return nil, fmt.Errorf("%s: HTTP %d for a part of the file", a.url, res.StatusCode)
	}
	data := make([]byte, end-start+1)
	if _, err := io.ReadFull(res.Body, data); err != nil {
		return nil, err
	}
	return data, nil
}

type osvEntry struct {
	ID        string        `json:"id"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Published time.Time     `json:"published"`
	Withdrawn string        `json:"withdrawn"`
	Aliases   []string      `json:"aliases"`
	Upstream  []string      `json:"upstream"`
	Related   []string      `json:"related"`
	Severity  []osvSeverity `json:"severity"`
	Affected  []osvAffected `json:"affected"`
}

type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced string `json:"introduced"`
			Fixed      string `json:"fixed"`
		} `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific struct {
		Urgency  string              `json:"urgency"`
		Binaries []map[string]string `json:"binaries"`
	} `json:"ecosystem_specific"`
	DatabaseSpecific struct {
		CVEsMap struct {
			CVEs []struct {
				ID       string        `json:"id"`
				Severity []osvSeverity `json:"severity"`
			} `json:"cves"`
		} `json:"cves_map"`
	} `json:"database_specific"`
}

// read collects what the archive says about the releases. The CVEs in wanted get their
// rating and description from it even when no release is affected.
func (a *osvArchive) read(feed string, releases []string, wanted map[string]bool) (*feedData, error) {
	zr, err := zip.NewReader(a, a.size)
	if err != nil {
		return nil, fmt.Errorf("%s list: %w", feed, err)
	}
	files := slices.DeleteFunc(slices.Clone(zr.File), func(f *zip.File) bool { return !usedOSVFile(feed, f.Name) })

	// The directory lists files in the order of their position, so each chunk is fetched once.
	data := newFeedData()
	for _, f := range files {
		if err := a.ctx.Err(); err != nil {
			return nil, err
		}
		b, err := readZipFile(f)
		if err != nil {
			return nil, fmt.Errorf("%s list, %s: %w", feed, f.Name, err)
		}
		var e osvEntry
		// One odd entry must not hide all the others.
		if json.Unmarshal(b, &e) != nil {
			continue
		}
		data.addOSV(&e, releases, wanted)
	}
	// SUSE files kernel-default under other kernels too. A name with entries of its own keeps them.
	for _, a := range data.advisories {
		for _, r := range a.ranges {
			delete(data.sources, binaryPackage{r.release, r.pkg})
		}
	}
	return data, nil
}

func readZipFile(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > osvMaxEntrySize {
		return nil, errors.New("entry is too large")
	}
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return io.ReadAll(io.LimitReader(r, osvMaxEntrySize))
}

func usedOSVFile(feed, name string) bool {
	switch feed {
	case feedUbuntu:
		// UBUNTU-CVE entries are 40 times the size and mostly list what has no fix.
		return strings.HasPrefix(name, "USN-")
	case feedDebian:
		return strings.HasPrefix(name, "DEBIAN-CVE-") || strings.HasPrefix(name, "DSA-") || strings.HasPrefix(name, "DLA-")
	}
	return true
}

var cveRe = regexp.MustCompile(`^(?:[A-Z]+-)?(CVE-\d{4}-\d{4,})$`)

func cveIDs(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, s := range l {
			if m := cveRe.FindStringSubmatch(s); m != nil {
				out = append(out, m[1])
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *feedData) addOSV(e *osvEntry, releases []string, wanted map[string]bool) {
	if e.Withdrawn != "" {
		return
	}
	all := cveIDs([]string{e.ID}, e.Aliases, e.Upstream, e.Related)
	if len(all) == 0 {
		return
	}
	// Only an entry about a single CVE describes and rates that CVE.
	single := cveRe.MatchString(e.ID) && len(all) == 1
	severity, score := scoreOf(e.Severity)
	if severity == SeverityUnknown {
		word, _, _ := strings.Cut(e.Summary, ":")
		severity = severityOfWord(word)
	}

	type groupKey struct{ cves, note string }
	groups := map[groupKey]*advisory{}
	var order []groupKey
	for i := range e.Affected {
		af := &e.Affected[i]
		release, note := releaseOf(af.Package.Ecosystem)
		if release == "" || !slices.Contains(releases, release) || skipAffected(af) {
			continue
		}
		cves := all
		if mapped := af.DatabaseSpecific.CVEsMap.CVEs; len(mapped) > 0 {
			ids := make([]string, 0, len(mapped))
			for _, c := range mapped {
				ids = append(ids, c.ID)
				if s, v := scoreOf(c.Severity); s != SeverityUnknown && cveRe.MatchString(c.ID) {
					d.addCVE(c.ID, cveInfo{severity: s, score: v})
				}
			}
			if cves = cveIDs(ids); len(cves) == 0 {
				continue
			}
		}
		key := groupKey{strings.Join(cves, ","), note}
		g := groups[key]
		if g == nil {
			g = &advisory{name: e.ID, cves: cves, severity: severity, fixNote: note}
			groups[key] = g
			order = append(order, key)
		}
		g.ranges = append(g.ranges, af.versionRanges(release)...)
		for _, name := range af.binaryNames() {
			if name != af.Package.Name {
				d.sources[binaryPackage{release, name}] = af.Package.Name
			}
		}
	}
	used := false
	for _, key := range order {
		if g := groups[key]; len(g.ranges) > 0 {
			g.ranges = compactRanges(g.ranges)
			d.advisories = append(d.advisories, *g)
			used = true
		}
	}
	if single && (used || wanted[all[0]]) {
		d.addCVE(all[0], cveInfo{severity: severity, score: score, summary: shorten(e.Details), published: e.Published})
	}
}

func compactRanges(r []versionRange) []versionRange {
	slices.SortFunc(r, func(a, b versionRange) int {
		return strings.Compare(a.release+"\x00"+a.pkg+"\x00"+a.introduced+"\x00"+a.fixed, b.release+"\x00"+b.pkg+"\x00"+b.introduced+"\x00"+b.fixed)
	})
	return slices.Compact(r)
}

func skipAffected(af *osvAffected) bool {
	return af.EcosystemSpecific.Urgency == "unimportant" || // Debian: no security impact
		strings.HasSuffix(af.Package.Name, "-debuginfo") || strings.HasSuffix(af.Package.Name, "-debugsource") ||
		strings.Contains(af.Package.PURL, "-sig-") // Rocky's special interest group kernels
}

func (af *osvAffected) versionRanges(release string) []versionRange {
	var out []versionRange
	for _, r := range af.Ranges {
		if r.Type != "ECOSYSTEM" {
			continue
		}
		open := false
		cur := versionRange{release: release, pkg: af.Package.Name}
		for _, ev := range r.Events {
			switch {
			case ev.Introduced != "":
				if open {
					out = append(out, cur)
				}
				cur.introduced, cur.fixed, open = ev.Introduced, "", true
				if cur.introduced == "0" {
					cur.introduced = ""
				}
			case ev.Fixed != "" && open:
				cur.fixed, open = ev.Fixed, false
				out = append(out, cur)
			}
		}
		if open {
			out = append(out, cur)
		}
	}
	return out
}

// binaryNames reads the two shapes in use: Ubuntu's {"binary_name": n, "binary_version": v}
// and SUSE's {n: v, …}.
func (af *osvAffected) binaryNames() []string {
	var out []string
	for _, b := range af.EcosystemSpecific.Binaries {
		if n, ok := b["binary_name"]; ok {
			out = append(out, n)
			continue
		}
		for n := range b {
			out = append(out, n)
		}
	}
	return out
}

func shorten(s string) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
	if r := []rune(s); len(r) > maxSummary {
		return strings.TrimSpace(string(r[:maxSummary])) + "…"
	}
	return s
}
