package vulns

import (
	"strings"

	cvss20 "github.com/pandatix/go-cvss/20"
	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss40 "github.com/pandatix/go-cvss/40"
)

// Severities, as stored and as the API returns them.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnknown  = "unknown"
)

var severityRanks = map[string]int16{SeverityCritical: 4, SeverityHigh: 3, SeverityMedium: 2, SeverityLow: 1}

func severityOfScore(score float64) string {
	switch {
	case score >= 9:
		return SeverityCritical
	case score >= 7:
		return SeverityHigh
	case score >= 4:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	}
	return SeverityUnknown
}

// severityOfWord reads the ratings the vendors use.
func severityOfWord(word string) string {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "critical":
		return SeverityCritical
	case "important", "high":
		return SeverityHigh
	case "moderate", "medium":
		return SeverityMedium
	case "low", "negligible":
		return SeverityLow
	}
	return SeverityUnknown
}

type osvSeverity struct {
	Type   string `json:"type"`
	Score  string `json:"score"`
	Source string `json:"source"`
}

// scoreOf picks one CVSS score, CVSS 3 before 4 before 2 and NVD's before others, and
// otherwise falls back to the vendor's rating.
func scoreOf(list []osvSeverity) (severity string, score *float64) {
	best := 0
	severity = SeverityUnknown
	for _, s := range list {
		rank := map[string]int{"CVSS_V3": 6, "CVSS_V4": 4, "CVSS_V2": 2}[s.Type]
		if rank == 0 {
			if score == nil && severity == SeverityUnknown {
				severity = severityOfWord(s.Score)
			}
			continue
		}
		if s.Source == "NVD" {
			rank++
		}
		if rank <= best {
			continue
		}
		if v, ok := baseScore(s.Score); ok {
			best, score, severity = rank, &v, severityOfScore(v)
		}
	}
	return severity, score
}

func baseScore(vector string) (float64, bool) {
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		if v, err := cvss40.ParseVector(vector); err == nil {
			return v.Score(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		if v, err := cvss31.ParseVector(vector); err == nil {
			return v.BaseScore(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		if v, err := cvss30.ParseVector(vector); err == nil {
			return v.BaseScore(), true
		}
	default:
		if v, err := cvss20.ParseVector(vector); err == nil {
			return v.BaseScore(), true
		}
	}
	return 0, false
}
