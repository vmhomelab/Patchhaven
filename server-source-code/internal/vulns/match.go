package vulns

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// windowsPackage stands for the operating system itself, which updates as a whole.
const windowsPackage = "Windows"

type installedPackage struct {
	name, version             string
	sourceName, sourceVersion string // empty where the same, or where the agent does not report them
}

type host struct {
	platform platform
	kernel   string // running kernel
	packages []installedPackage
	// knowsSources is set when the agent reports source packages, so an empty one means "the same".
	knowsSources bool
}

// target is an installed version to look up in the lists.
type target struct {
	key     string // package name in the lists
	group   string // name the finding is shown under
	binary  string
	version string
	// newest is the installed version of a kernel that is waiting for a restart.
	newest string
}

// affectedRange is a version range together with its advisory.
type affectedRange struct {
	versionRange
	advisory, severity, fixNote string
	cves                        []string
}

// finding is a vulnerability of one package on one host.
type finding struct {
	cve, pkg          string
	packages          []string
	installed, fixed  string
	fixNote, advisory string
	severity          string
	restartFixes      bool
}

var (
	binNMURe         = regexp.MustCompile(`\+b\d+$`)
	debKernelImageRe = regexp.MustCompile(`^linux-(?:image|modules|modules-extra|image-unsigned)-(\d.*)$`)
	debSignedRe      = regexp.MustCompile(`^linux-signed(?:-(?:amd64|arm64|i386|armhf))?`)
	rpmArchRe        = regexp.MustCompile(`\.(?:x86_64|aarch64|ppc64le|s390x|i686|riscv64)(?:[+_].*)?$`)
	suseFlavorRe     = regexp.MustCompile(`-[a-z][a-z0-9_]*$`)
	rpmKernelRe      = regexp.MustCompile(`^kernel(?:-(?:rt|default|64k))?(?:-(?:base|core|modules|modules-core|modules-extra))?$`)
	// Built from the kernel's source, but not the kernel that runs.
	rpmKernelToolRe = regexp.MustCompile(`^(?:kernel-.*|perf|python3-perf|bpftool|rtla|rv|libperf)$`)
)

// isDebKernelSource tells the kernel's own source packages from those that only share the prefix.
func isDebKernelSource(source string) bool {
	if source == "linux" {
		return true
	}
	if !strings.HasPrefix(source, "linux-") {
		return false
	}
	for _, p := range []string{"linux-firmware", "linux-atm", "linux-base", "linux-ftpd", "linux-user-chroot", "linux-apfs", "linux-wlan"} {
		if strings.HasPrefix(source, p) {
			return false
		}
	}
	return true
}

// targets lists what to look up. Of the installed kernels only the running one counts.
func (h *host) targets(sources map[string]string) []target {
	if h.platform.scheme == schemeWindows {
		m := winKernelRe.FindStringSubmatch(h.kernel)
		if m == nil {
			return nil
		}
		return []target{{key: windowsPackage, group: windowsPackage, binary: windowsPackage, version: m[1]}}
	}
	out := make([]target, 0, len(h.packages))
	newest := map[string]string{} // kernel group to its newest installed version
	for _, p := range h.packages {
		if p.version == "" {
			continue
		}
		var t target
		var running bool
		switch h.platform.scheme {
		case schemeRPM:
			t, running = h.rpmTarget(p, sources)
		default:
			t, running = h.sourceTarget(p, sources)
			if t.newest != "" && h.platform.scheme.compare(t.newest, newest[t.group]) > 0 {
				newest[t.group] = t.newest
			}
		}
		if running && t.key != "" {
			out = append(out, t)
		}
	}
	for i := range out {
		if v := newest[out[i].group]; v != "" && out[i].newest != "" {
			out[i].newest = v
		}
	}
	return out
}

// sourceTarget is for lists that name source packages.
func (h *host) sourceTarget(p installedPackage, sources map[string]string) (t target, use bool) {
	source := p.sourceName
	if source == "" && !h.knowsSources {
		source = sources[p.name]
	}
	source = cmp.Or(source, p.name)
	version := p.sourceVersion
	if version == "" {
		version = p.version
		if h.platform.scheme == schemeDeb {
			version = binNMURe.ReplaceAllString(version, "")
		}
	}
	t = target{key: source, group: source, binary: p.name, version: version}
	if h.platform.scheme != schemeDeb || !isDebKernelSource(source) {
		return t, true
	}
	m := debKernelImageRe.FindStringSubmatch(p.name)
	if m == nil {
		return target{}, false
	}
	key := "linux" + debSignedRe.ReplaceAllString(source, "")
	switch {
	case source == p.name && h.platform.feed == feedDebian:
		key = "linux"
	case source == p.name:
		return target{}, false // an Ubuntu kernel of an unknown flavour
	case !debSignedRe.MatchString(source):
		key = source
	}
	// The signed images have a source version of their own; the lists use the image's.
	t.key, t.group, t.version, t.newest = key, key, p.version, p.version
	return t, m[1] == h.kernel
}

// rpmTarget is for lists that name binary packages, except SUSE's.
func (h *host) rpmTarget(p installedPackage, sources map[string]string) (t target, use bool) {
	t = target{key: p.name, group: cmp.Or(p.sourceName, p.name), binary: p.name, version: p.version}
	if h.platform.feed == feedSUSE || h.platform.feed == feedOpenSUSE {
		t.key = cmp.Or(sources[p.name], p.name)
		t.group = t.key
	}
	if !rpmKernelRe.MatchString(p.name) {
		return t, !rpmKernelToolRe.MatchString(p.name)
	}
	if running := h.runningRPMKernel(); running != "" && running != p.version {
		t.version, t.newest = running, p.version
	}
	return t, true
}

func (h *host) runningRPMKernel() string {
	switch h.platform.feed {
	case feedSUSE, feedOpenSUSE:
		v := suseFlavorRe.ReplaceAllString(h.kernel, "")
		if v == h.kernel || !strings.Contains(v, "-") {
			return ""
		}
		// uname leaves out the last number of the release, the rebuild count.
		return v + ".999"
	default:
		v := rpmArchRe.ReplaceAllString(h.kernel, "")
		if !strings.Contains(v, ".el") {
			return ""
		}
		return v
	}
}

// match compares the targets with the ranges of their packages.
func (h *host) match(targets []target, ranges map[string][]affectedRange) []finding {
	type key struct{ cve, group string }
	compare := h.platform.scheme.compare
	found := map[key]*finding{}
	var order []key
	for _, t := range targets {
		for _, r := range ranges[t.key] {
			if !r.affects(t.version, t.binary, compare) {
				continue
			}
			restart := t.newest != "" && r.fixed != "" && compare(t.newest, r.fixed) >= 0
			for _, cve := range r.cves {
				k := key{cve, t.group}
				f := found[k]
				if f == nil {
					f = &finding{cve: cve, pkg: t.group, installed: t.version, restartFixes: true}
					found[k] = f
					order = append(order, k)
				}
				if !slices.Contains(f.packages, t.binary) {
					f.packages = append(f.packages, t.binary)
				}
				f.restartFixes = f.restartFixes && restart
				if f.advisory == "" || betterFix(r, f, compare) {
					f.fixed, f.fixNote, f.advisory = r.fixed, r.fixNote, r.advisory
				}
				if severityRanks[r.severity] > severityRanks[f.severity] {
					f.severity = r.severity
				}
			}
		}
	}
	out := make([]finding, 0, len(order))
	for _, k := range order {
		slices.Sort(found[k].packages)
		out = append(out, *found[k])
	}
	return out
}

// betterFix prefers a fix over none, one without a subscription, and then the later version,
// which closes every advisory for the CVE.
func betterFix(r affectedRange, f *finding, compare func(a, b string) int) bool {
	if (r.fixed != "") != (f.fixed != "") {
		return r.fixed != ""
	}
	if r.fixed == "" {
		return false
	}
	if pro, had := isSubscription(r.fixNote), isSubscription(f.fixNote); pro != had {
		return !pro
	}
	return compare(r.fixed, f.fixed) > 0
}

func isSubscription(note string) bool { return note == noteUbuntuPro || note == noteSUSELTSS }

func (r *affectedRange) affects(version, name string, compare func(a, b string) int) bool {
	if r.introduced != "" && compare(version, r.introduced) < 0 {
		return false
	}
	if r.fixed == "" {
		return true
	}
	return sameModuleStream(name, version, r.fixed) && compare(version, r.fixed) < 0
}

// Module streams whose name has two numbers, such as php:8.2. The others use one.
var minorStreamRe = regexp.MustCompile(`^(?:php|ruby|rubygem|perl|mariadb|nginx|python3|maven|varnish|httpd|subversion|swig|postgis)`)

// sameModuleStream keeps the fixes of one module stream away from the others: an advisory for
// nodejs:20 says nothing about the host's nodejs:18.
func sameModuleStream(name, installed, fixed string) bool {
	a, b := strings.Contains(installed, ".module"), strings.Contains(fixed, ".module")
	if !a && !b {
		return true
	}
	if a != b {
		return false
	}
	n := 1
	if minorStreamRe.MatchString(name) {
		n = 2
	}
	return streamOf(installed, n) == streamOf(fixed, n)
}

func streamOf(evr string, parts int) string {
	_, version, _ := splitRPMEVR(evr)
	f := strings.SplitN(version, ".", parts+1)
	return strings.Join(f[:min(parts, len(f))], ".")
}
