package vulns

import (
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
	msrcBase = "https://api.msrc.microsoft.com/cvrf/v3.0"
	// Windows updates are cumulative, so older months only matter to a host that is further behind.
	msrcMonths  = 36
	msrcMaxSize = 128 << 20
)

type msrcMonth struct {
	ID       string `json:"ID"` // such as 2026-Dec
	Released string `json:"InitialReleaseDate"`
	Revised  string `json:"CurrentReleaseDate"`
}

type msrcText struct {
	Value string `json:"Value"`
}

type msrcDocument struct {
	ProductTree struct {
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []msrcVulnerability `json:"Vulnerability"`
}

type msrcVulnerability struct {
	CVE     string   `json:"CVE"`
	Title   msrcText `json:"Title"`
	Threats []struct {
		Type        int      `json:"Type"`
		Description msrcText `json:"Description"`
		ProductID   []string `json:"ProductID"`
	} `json:"Threats"`
	CVSSScoreSets []struct {
		BaseScore float64  `json:"BaseScore"`
		ProductID []string `json:"ProductID"`
	} `json:"CVSSScoreSets"`
	Remediations []struct {
		Type        int      `json:"Type"`
		Description msrcText `json:"Description"`
		ProductID   []string `json:"ProductID"`
		FixedBuild  string   `json:"FixedBuild"`
		SubType     string   `json:"SubType"`
	} `json:"Remediations"`
}

const (
	msrcThreatSeverity       = 3
	msrcRemediationVendorFix = 2
)

func msrcGet(ctx context.Context, client *http.Client, u string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("microsoft list: HTTP %d", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, msrcMaxSize)).Decode(into); err != nil {
		return fmt.Errorf("microsoft list: %w", err)
	}
	return nil
}

// msrcRecentMonths lists the monthly documents, newest first.
func msrcRecentMonths(ctx context.Context, client *http.Client, base string, now time.Time) ([]msrcMonth, error) {
	var list struct {
		Value []msrcMonth `json:"value"`
	}
	if err := msrcGet(ctx, client, base+"/updates", &list); err != nil {
		return nil, err
	}
	oldest := now.AddDate(0, -msrcMonths, 0).Format("2006-01")
	months := slices.DeleteFunc(list.Value, func(m msrcMonth) bool { return m.ID == "" || m.Released < oldest })
	if len(months) == 0 {
		return nil, errors.New("microsoft list: no recent months in the answer")
	}
	slices.SortFunc(months, func(a, b msrcMonth) int { return strings.Compare(b.Released, a.Released) })
	return months, nil
}

func msrcRead(ctx context.Context, client *http.Client, base string, m msrcMonth, releases []string) (*feedData, error) {
	var doc msrcDocument
	if err := msrcGet(ctx, client, base+"/cvrf/"+url.PathEscape(m.ID), &doc); err != nil {
		return nil, err
	}
	published, _ := time.Parse("2006-01", m.Released[:min(7, len(m.Released))])
	if t, err := time.Parse(time.RFC3339, m.Released); err == nil {
		published = t
	}
	return doc.data(releases, published), nil
}

var (
	windowsBuildRe = regexp.MustCompile(`^\d+\.\d+\.(\d{4,5})\.\d+$`)
	kbRe           = regexp.MustCompile(`^\d{6,8}$`)
)

func (doc *msrcDocument) data(releases []string, published time.Time) *feedData {
	kinds := map[string]string{} // product ID to client or server
	for _, p := range doc.ProductTree.FullProductName {
		switch {
		case strings.HasPrefix(p.Value, "Windows Server"):
			kinds[p.ProductID] = "server"
		case strings.HasPrefix(p.Value, "Windows 1"):
			kinds[p.ProductID] = "client"
		}
	}
	data := newFeedData()
	for i := range doc.Vulnerability {
		v := &doc.Vulnerability[i]
		if !cveRe.MatchString(v.CVE) {
			continue
		}
		type fix struct{ build, kb string }
		fixes := map[string]fix{}
		products := map[string]bool{}
		for _, r := range v.Remediations {
			m := windowsBuildRe.FindStringSubmatch(r.FixedBuild)
			if m == nil || r.Type != msrcRemediationVendorFix {
				continue
			}
			for _, id := range r.ProductID {
				kind := kinds[id]
				release := windowsRelease(kind, m[1])
				if kind == "" || !slices.Contains(releases, release) {
					continue
				}
				products[id] = true
				// Some documents say 10.1 for 10.0, which no host ever reaches.
				build := strings.Replace(r.FixedBuild, "10.1.", "10.0.", 1)
				// A hotpatch has a lower build than the cumulative update of the same month,
				// and only hosts on hotpatches ever have a build between the two.
				// The KB shown is the cumulative update's, which every host can install.
				f, ok := fixes[release]
				if !ok || compareBuild(build, f.build) < 0 {
					f.build = build
				}
				if kbRe.MatchString(r.Description.Value) && (f.kb == "" || !strings.Contains(r.SubType, "Hotpatch")) {
					f.kb = "KB" + r.Description.Value
				}
				fixes[release] = f
			}
		}
		if len(fixes) == 0 {
			continue
		}
		info := cveInfo{severity: SeverityUnknown, summary: shorten(v.Title.Value), published: published}
		applies := func(ids []string) bool {
			return slices.ContainsFunc(ids, func(id string) bool { return products[id] })
		}
		for _, s := range v.CVSSScoreSets {
			if applies(s.ProductID) && s.BaseScore > 0 && (info.score == nil || s.BaseScore > *info.score) {
				score := s.BaseScore
				info.score, info.severity = &score, severityOfScore(score)
			}
		}
		for _, t := range v.Threats {
			if info.severity == SeverityUnknown && t.Type == msrcThreatSeverity && applies(t.ProductID) {
				info.severity = severityOfWord(t.Description.Value)
			}
		}
		data.addCVE(v.CVE, info)
		for release, f := range fixes {
			data.advisories = append(data.advisories, advisory{
				name: v.CVE, cves: []string{v.CVE}, severity: info.severity, fixNote: f.kb,
				ranges: []versionRange{{release: release, pkg: windowsPackage, fixed: f.build}},
			})
		}
	}
	return data
}
