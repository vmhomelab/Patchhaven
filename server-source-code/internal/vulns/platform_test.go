package vulns

import "testing"

func TestPlatformOf(t *testing.T) {
	for _, tc := range []struct{ os, version, kernel, want string }{
		{"Debian GNU/Linux", "12 (bookworm)", "", "Debian:12"},
		{"Ubuntu", "24.04.5 LTS (Noble Numbat)", "", "Ubuntu:24.04"},
		{"Alpine Linux", "3.20.3", "", "Alpine:v3.20"},
		{"Alpine Linux", "3.23.0_alpha20260101", "", ""},
		{"Rocky Linux", "9.5 (Blue Onyx)", "", "Rocky Linux:9"},
		{"AlmaLinux", "10.0 (Purple Lion)", "", "AlmaLinux:10"},
		{"Red Hat Enterprise Linux", "8.10 (Ootpa)", "", "Red Hat:8"},
		{"CentOS Linux", "7 (Core)", "", "Red Hat:7"},
		{"CentOS Stream", "9", "", ""},
		{"openSUSE Leap", "15.6", "", "openSUSE:Leap 15.6"},
		{"openSUSE Tumbleweed", "20260101", "", "openSUSE:Tumbleweed"},
		{"SLES", "15-SP6", "", "SUSE:15 SP6"},
		{"SLES", "15.6", "", "SUSE:15 SP6"},
		{"SLES", "16.0", "", "SUSE:16.0"},
		{"Windows", "Server 2022 (21H2)", "10.0.20348.2762 Build 20348.2762", "Windows:server:20348"},
		{"Windows", "24H2", "10.0.26100.9999 Build 26100.9999", "Windows:client:26100"},
		{"Windows", "24H2", "", ""},
		{"Arch Linux", "rolling", "6.1", ""},
		{"FreeBSD", "14.1", "14.1-RELEASE", ""},
		{"Ubuntu", "", "", ""},
	} {
		p, ok := platformOf(tc.os, tc.version, tc.kernel)
		if ok != (tc.want != "") || (ok && p.release != tc.want) {
			t.Errorf("platformOf(%q, %q) = %q, %v, want %q", tc.os, tc.version, p.release, ok, tc.want)
		}
	}
}

func TestReleaseOf(t *testing.T) {
	for in, want := range map[string][2]string{
		"Debian:12":                                          {"Debian:12"},
		"Debian":                                             {},
		"Ubuntu:24.04:LTS":                                   {"Ubuntu:24.04"},
		"Ubuntu:Pro:22.04:LTS":                               {"Ubuntu:22.04", noteUbuntuPro},
		"Ubuntu:Pro:FIPS-updates:22.04:LTS":                  {},
		"Alpine:v3.20":                                       {"Alpine:v3.20"},
		"Red Hat:enterprise_linux:9::baseos":                 {"Red Hat:9"},
		"Red Hat:openshift:4.16::el9":                        {},
		"openSUSE:Leap 15.6":                                 {"openSUSE:Leap 15.6"},
		"SUSE:Linux Enterprise Server 15 SP6":                {"SUSE:15 SP6"},
		"SUSE:Linux Enterprise Server 15 SP4-LTSS":           {"SUSE:15 SP4", noteSUSELTSS},
		"SUSE:Linux Enterprise Module for Basesystem 15 SP6": {"SUSE:15 SP6"},
		"SUSE:Linux Enterprise Micro 5.5":                    {},
	} {
		if release, note := releaseOf(in); release != want[0] || note != want[1] {
			t.Errorf("releaseOf(%q) = %q, %q, want %q", in, release, note, want)
		}
	}
}

func TestScoreOf(t *testing.T) {
	const high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"     // 7.5
	const critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // 9.8
	for name, tc := range map[string]struct {
		in       []osvSeverity
		severity string
		score    float64
	}{
		"none":            {nil, SeverityUnknown, 0},
		"vendor word":     {[]osvSeverity{{Type: "Ubuntu", Score: "negligible"}}, SeverityLow, 0},
		"score over word": {[]osvSeverity{{Type: "Ubuntu", Score: "low"}, {Type: "CVSS_V3", Score: high}}, SeverityHigh, 7.5},
		"NVD first":       {[]osvSeverity{{Type: "CVSS_V3", Score: high}, {Type: "CVSS_V3", Score: critical, Source: "NVD"}}, SeverityCritical, 9.8},
		"3 before 2":      {[]osvSeverity{{Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:C/I:C/A:C"}, {Type: "CVSS_V3", Score: high}}, SeverityHigh, 7.5},
		"broken vector":   {[]osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:X"}}, SeverityUnknown, 0},
	} {
		severity, score := scoreOf(tc.in)
		if severity != tc.severity || (score == nil) != (tc.score == 0) || (score != nil && *score != tc.score) {
			t.Errorf("%s: %s %v", name, severity, score)
		}
	}
}
