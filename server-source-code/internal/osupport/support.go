package osupport

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Support says until when an operating system gets security updates.
type Support struct {
	// Name is the release, such as "Ubuntu 22.04".
	Name string `json:"name"`
	// EndsOn is the last day (YYYY-MM-DD), or empty when support ended on an unknown day.
	EndsOn string `json:"ends_on,omitempty"`
	// DaysLeft is negative once support has ended.
	DaysLeft int  `json:"days_left"`
	Ended    bool `json:"ended"`
	// ExtendedName and ExtendedUntil describe extended support that has not ended yet.
	// It usually costs extra, so it does not count for the fields above.
	ExtendedName  string `json:"extended_name,omitempty"`
	ExtendedUntil string `json:"extended_until,omitempty"`
}

// osProducts maps the reported system (NAME from os-release on Linux), in lower case, to the endoflife.date
// product and the name to show. A system that is not listed, such as a rolling
// release, has no known end of support.
var osProducts = map[string]struct{ product, label string }{
	"ubuntu":                               {"ubuntu", "Ubuntu"},
	"debian":                               {"debian", "Debian"},
	"debian gnu/linux":                     {"debian", "Debian"},
	"devuan gnu/linux":                     {"devuan", "Devuan"},
	"red hat enterprise linux":             {"rhel", "Red Hat Enterprise Linux"},
	"red hat enterprise linux server":      {"rhel", "Red Hat Enterprise Linux"},
	"red hat enterprise linux workstation": {"rhel", "Red Hat Enterprise Linux"},
	"centos":                               {"centos", "CentOS Linux"},
	"centos linux":                         {"centos", "CentOS Linux"},
	"centos stream":                        {"centos-stream", "CentOS Stream"},
	"almalinux":                            {"almalinux", "AlmaLinux"},
	"rocky linux":                          {"rocky-linux", "Rocky Linux"},
	"oracle linux server":                  {"oracle-linux", "Oracle Linux"},
	"amazon linux":                         {"amazon-linux", "Amazon Linux"},
	"amazon linux ami":                     {"amazon-linux", "Amazon Linux"},
	"fedora":                               {"fedora", "Fedora"},
	"fedora linux":                         {"fedora", "Fedora"},
	"alpine linux":                         {"alpine-linux", "Alpine Linux"},
	"opensuse leap":                        {"opensuse", "openSUSE Leap"},
	"sles":                                 {"sles", "SUSE Linux Enterprise Server"},
	"linux mint":                           {"linuxmint", "Linux Mint"},
	"pop!_os":                              {"pop-os", "Pop!_OS"},
	"nixos":                                {"nixos", "NixOS"},
	"mageia":                               {"mageia", "Mageia"},
	"freebsd":                              {"freebsd", "FreeBSD"},
}

var (
	versionRe       = regexp.MustCompile(`^\d+(\.\d+)*`)
	suseVersionRe   = regexp.MustCompile(`^(\d+)(?:(?:-SP|\.)(\d+))?`)
	serverRe        = regexp.MustCompile(`^Server (\w+)`)
	clientVersionRe = regexp.MustCompile(`^(\d{4}|\d{2}H\d)$`)
	windowsBuildRe  = regexp.MustCompile(`^\d+\.\d+\.(\d+)`)
)

// Lookup returns the support of an operating system as an agent reports it, or
// nil when the end of support is not known.
func (c *Catalog) Lookup(osType, osVersion, kernelVersion string, now time.Time) *Support {
	osType, osVersion = strings.TrimSpace(osType), strings.TrimSpace(osVersion)
	if strings.EqualFold(osType, "windows") {
		return c.lookupWindows(osVersion, kernelVersion, now)
	}
	known, ok := osProducts[strings.ToLower(osType)]
	if !ok {
		return nil
	}
	p, r, ok := c.release(known.product, releaseNames(known.product, osVersion)...)
	if !ok {
		return nil
	}
	return newSupport(known.label+" "+r.Name, p, r, now)
}

// releaseNames lists the releases a version can belong to, the most precise
// first: "22.04.3 LTS" is 22.04.3, 22.04 or 22.
func releaseNames(productName, version string) []string {
	if productName == "sles" {
		m := suseVersionRe.FindStringSubmatch(version)
		if m == nil {
			return nil
		}
		if m[2] == "" {
			m[2] = "0"
		}
		return []string{m[1] + "." + m[2]}
	}
	v := versionRe.FindString(version)
	if v == "" {
		return nil
	}
	names := []string{v}
	for i := strings.LastIndexByte(v, '.'); i > 0; i = strings.LastIndexByte(v, '.') {
		v = v[:i]
		names = append(names, v)
	}
	return names
}

func (c *Catalog) lookupWindows(version, kernelVersion string, now time.Time) *Support {
	build := 0
	if m := windowsBuildRe.FindStringSubmatch(kernelVersion); m != nil {
		build, _ = strconv.Atoi(m[1])
	}
	if m := serverRe.FindStringSubmatch(version); m != nil {
		name := strings.ToLower(m[1])
		p, r, ok := c.release("windows-server", name, name+"-ac", name+"-sac")
		if !ok {
			return nil
		}
		return newSupport("Windows Server "+m[1], p, r, now)
	}
	// Older agents leave out "Server". Their build numbers up to Server 2022 were
	// never, or only as a long-term edition with other dates, used by a client.
	switch build {
	case 0, 14393, 17763, 20348:
		return nil
	}
	if !clientVersionRe.MatchString(version) {
		return nil
	}
	major := "10"
	if build >= 22000 {
		major = "11"
	}
	name := major + "-" + strings.ToLower(version)
	label := "Windows " + major + " " + version
	if p, r, ok := c.release("windows", name); ok {
		return newSupport(label, p, r, now)
	}
	// The agent does not report the edition. Enterprise and Education get
	// updates a year longer, so the name says which editions are meant.
	p, r, ok := c.release("windows", name+"-w")
	if !ok {
		return nil
	}
	return newSupport(label+" (Home and Pro)", p, r, now)
}

func newSupport(name string, p product, r release, now time.Time) *Support {
	s := &Support{Name: name}
	if days, ok := daysUntil(r.EolFrom, now); ok {
		s.EndsOn, s.DaysLeft, s.Ended = r.EolFrom, days, days < 0
	} else if r.IsEol {
		s.DaysLeft, s.Ended = -1, true
	} else {
		return nil
	}
	if days, ok := daysUntil(r.EoesFrom, now); ok && days >= 0 {
		s.ExtendedName, s.ExtendedUntil = p.Labels.Eoes, r.EoesFrom
		if s.ExtendedName == "" {
			s.ExtendedName = "offered by the vendor"
		}
	}
	return s
}

func daysUntil(date string, now time.Time) (int, bool) {
	day, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return 0, false
	}
	today := now.UTC().Truncate(24 * time.Hour)
	return int(day.Sub(today).Hours() / 24), true
}
