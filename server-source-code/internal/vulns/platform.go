// Package vulns finds the known vulnerabilities (CVEs) in the packages of each host.
//
// It downloads the public lists of the Linux distributions (from OSV) and of Microsoft and
// compares them with the inventory on this server. Nothing about a host is sent out.
package vulns

import (
	"regexp"
	"strings"
)

type scheme int // how versions compare

const (
	schemeDeb scheme = iota
	schemeRPM
	schemeAPK
	schemeWindows
)

func (s scheme) compare(a, b string) int {
	switch s {
	case schemeRPM:
		return compareRPMEVR(a, b)
	case schemeAPK:
		return compareAPK(a, b)
	case schemeWindows:
		return compareBuild(a, b)
	default:
		return compareDeb(a, b)
	}
}

// Feeds. The OSV ones are the directory names in OSV's bucket.
const (
	feedDebian   = "Debian"
	feedUbuntu   = "Ubuntu"
	feedAlpine   = "Alpine"
	feedRocky    = "Rocky Linux"
	feedAlma     = "AlmaLinux"
	feedRedHat   = "Red Hat"
	feedOpenSUSE = "openSUSE"
	feedSUSE     = "SUSE"
	feedWindows  = "Windows"
)

// platform is where the vulnerabilities of a host's operating system are listed.
type platform struct {
	feed    string
	release string // key of vuln_ranges.release, such as "Debian:12"
	scheme  scheme
}

var (
	majorRe     = regexp.MustCompile(`^(\d+)`)
	minorRe     = regexp.MustCompile(`^(\d+\.\d+)`)
	slesRe      = regexp.MustCompile(`^(\d+)(?:[-. ]?SP(\d+)|\.(\d+))?`)
	winKernelRe = regexp.MustCompile(`^(\d+\.\d+\.(\d+)\.\d+)`)
)

// platformOf returns false for an operating system without a list.
func platformOf(osType, osVersion, kernelVersion string) (platform, bool) {
	name, version := strings.ToLower(osType), strings.TrimSpace(osVersion)
	major := majorRe.FindString(version)
	minor := minorRe.FindString(version)
	linux := func(feed, release string, s scheme) (platform, bool) {
		return platform{feed: feed, release: feed + ":" + release, scheme: s}, release != ""
	}
	switch {
	case strings.Contains(name, "windows"):
		m := winKernelRe.FindStringSubmatch(kernelVersion)
		if m == nil {
			return platform{}, false
		}
		kind := "client"
		if strings.HasPrefix(version, "Server") {
			kind = "server"
		}
		return platform{feed: feedWindows, release: windowsRelease(kind, m[2]), scheme: schemeWindows}, true
	case strings.HasPrefix(name, "debian"), strings.HasPrefix(name, "raspbian"):
		return linux(feedDebian, major, schemeDeb)
	case strings.HasPrefix(name, "ubuntu"):
		return linux(feedUbuntu, minor, schemeDeb)
	case strings.HasPrefix(name, "alpine"):
		if minor == "" || strings.Contains(version, "_alpha") {
			return platform{}, false
		}
		return linux(feedAlpine, "v"+minor, schemeAPK)
	case strings.HasPrefix(name, "rocky"):
		return linux(feedRocky, major, schemeRPM)
	case strings.HasPrefix(name, "almalinux"):
		return linux(feedAlma, major, schemeRPM)
	case strings.HasPrefix(name, "red hat enterprise linux"),
		// CentOS Linux ships Red Hat's packages with the same versions, CentOS Stream does not.
		strings.HasPrefix(name, "centos linux"):
		return linux(feedRedHat, major, schemeRPM)
	case strings.HasPrefix(name, "opensuse tumbleweed"):
		return linux(feedOpenSUSE, "Tumbleweed", schemeRPM)
	case strings.HasPrefix(name, "opensuse leap"):
		if minor == "" {
			return platform{}, false
		}
		return linux(feedOpenSUSE, "Leap "+minor, schemeRPM)
	case strings.HasPrefix(name, "sles"), strings.HasPrefix(name, "suse linux enterprise server"):
		return linux(feedSUSE, slesRelease(version), schemeRPM)
	}
	return platform{}, false
}

func windowsRelease(kind, build string) string { return feedWindows + ":" + kind + ":" + build }

// slesRelease turns "15-SP6" into "15 SP6"; from 16 on the releases read "16.0".
func slesRelease(version string) string {
	m := slesRe.FindStringSubmatch(version)
	switch {
	case m == nil:
		return ""
	case m[2] != "":
		return m[1] + " SP" + m[2]
	case m[3] != "" && len(m[1]) == 2 && m[1] >= "16":
		return m[1] + "." + m[3]
	case m[3] != "":
		return m[1] + " SP" + m[3]
	}
	return m[1]
}

const (
	noteUbuntuPro = "Ubuntu Pro"
	noteSUSELTSS  = "SUSE LTSS"
)

var suseSuffixRe = regexp.MustCompile(` (\d+(?: SP\d+|\.\d+)?)(-LTSS)?$`)

// releaseOf maps an OSV ecosystem such as "Ubuntu:Pro:22.04:LTS" to a release key. The note
// names a subscription that the fix needs.
func releaseOf(ecosystem string) (release, note string) {
	distro, rest, ok := strings.Cut(ecosystem, ":")
	if !ok {
		return "", ""
	}
	switch distro {
	case feedUbuntu:
		rest = strings.TrimSuffix(rest, ":LTS")
		if after, pro := strings.CutPrefix(rest, "Pro:"); pro {
			rest, note = after, noteUbuntuPro
		}
		// FIPS and realtime builds are separate package sets.
		if strings.Contains(rest, ":") {
			return "", ""
		}
	case feedRedHat:
		after, base := strings.CutPrefix(rest, "enterprise_linux:")
		if !base {
			return "", ""
		}
		rest = majorRe.FindString(after)
	case feedSUSE:
		if !strings.HasPrefix(rest, "Linux Enterprise ") || strings.Contains(rest, "Micro") ||
			strings.Contains(rest, "Desktop") || strings.Contains(rest, "for SAP") ||
			strings.Contains(rest, "High Performance") || strings.Contains(rest, "Live Patching") {
			return "", ""
		}
		m := suseSuffixRe.FindStringSubmatch(rest)
		if m == nil {
			return "", ""
		}
		if rest = m[1]; m[2] != "" {
			note = noteSUSELTSS
		}
	}
	return distro + ":" + rest, note
}
