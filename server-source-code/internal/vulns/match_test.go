package vulns

import (
	"slices"
	"testing"
)

func rng(pkg, introduced, fixed, note string, cves ...string) affectedRange {
	return affectedRange{versionRange: versionRange{pkg: pkg, introduced: introduced, fixed: fixed}, advisory: "A-" + fixed, fixNote: note, severity: SeverityHigh, cves: cves}
}

func findings(h host, sources map[string]string, ranges ...affectedRange) map[string]finding {
	byKey := map[string][]affectedRange{}
	for _, r := range ranges {
		byKey[r.pkg] = append(byKey[r.pkg], r)
	}
	out := map[string]finding{}
	for _, f := range h.match(h.targets(sources), byKey) {
		out[f.cve+" "+f.pkg] = f
	}
	return out
}

func mustPlatform(t *testing.T, os, version, kernel string) platform {
	t.Helper()
	p, ok := platformOf(os, version, kernel)
	if !ok {
		t.Fatalf("no platform for %s %s", os, version)
	}
	return p
}

func TestMatchSourcePackages(t *testing.T) {
	h := host{platform: mustPlatform(t, "Debian", "12", ""), knowsSources: true, packages: []installedPackage{
		{name: "libssl3", version: "3.0.15-1", sourceName: "openssl"},
		{name: "openssl", version: "3.0.15-1"},
		{name: "bash", version: "5.2.15-2+b7", sourceVersion: "5.2.15-2"},
		{name: "curl", version: "8.0-1"},
	}}
	got := findings(h, nil,
		rng("openssl", "", "3.0.16-1", "", "CVE-2026-0001"),
		rng("openssl", "", "3.0.17-1", "", "CVE-2026-0001"),
		rng("openssl", "", "3.0.15-1", "", "CVE-2026-0002"), // already installed
		rng("openssl", "3.1", "3.1.5", "", "CVE-2026-0003"), // not yet introduced
		rng("bash", "", "5.2.15-2", "", "CVE-2026-0004"),    // a rebuild is no fix of its own
		rng("curl", "", "", "", "CVE-2026-0005"),
	)
	if len(got) != 2 {
		t.Fatalf("findings = %+v", got)
	}
	ssl := got["CVE-2026-0001 openssl"]
	if ssl.fixed != "3.0.17-1" || !slices.Equal(ssl.packages, []string{"libssl3", "openssl"}) || ssl.restartFixes {
		t.Errorf("openssl = %+v", ssl)
	}
	if curl := got["CVE-2026-0005 curl"]; curl.fixed != "" || curl.advisory == "" {
		t.Errorf("curl = %+v", curl)
	}
}

func TestMatchPrefersFixWithoutSubscription(t *testing.T) {
	h := host{platform: mustPlatform(t, "Ubuntu", "22.04", ""), packages: []installedPackage{{name: "libx", version: "1-1"}}}
	// Older agents report no source packages, the list's own mapping stands in.
	got := findings(h, map[string]string{"libx": "x"},
		rng("x", "", "1-3+esm1", noteUbuntuPro, "CVE-2026-0001"), rng("x", "", "1-2", "", "CVE-2026-0001"))
	if f := got["CVE-2026-0001 x"]; f.fixed != "1-2" || f.fixNote != "" {
		t.Errorf("finding = %+v", f)
	}
}

func TestMatchRunningKernelOnly(t *testing.T) {
	deb := host{platform: mustPlatform(t, "Ubuntu", "24.04", ""), kernel: "6.8.0-45-generic", knowsSources: true, packages: []installedPackage{
		{name: "linux-image-6.8.0-31-generic", version: "6.8.0-31.31", sourceName: "linux-signed"},
		{name: "linux-image-6.8.0-45-generic", version: "6.8.0-45.45", sourceName: "linux-signed"},
		{name: "linux-image-6.8.0-60-generic", version: "6.8.0-60.60", sourceName: "linux-signed"},
		{name: "linux-libc-dev", version: "6.8.0-31.31", sourceName: "linux"},
		{name: "linux-firmware", version: "1"},
	}}
	got := findings(deb, nil, rng("linux", "", "6.8.0-40.40", "", "CVE-2026-0001"),
		rng("linux", "", "6.8.0-50.50", "", "CVE-2026-0002"), rng("linux", "", "6.8.0-70.70", "", "CVE-2026-0003"))
	if len(got) != 2 || !got["CVE-2026-0002 linux"].restartFixes || got["CVE-2026-0003 linux"].restartFixes {
		t.Errorf("Ubuntu findings = %+v", got)
	}

	rocky := host{platform: mustPlatform(t, "Rocky Linux", "9.5", ""), kernel: "5.14.0-503.14.1.el9_5.x86_64", packages: []installedPackage{
		{name: "kernel-core", version: "5.14.0-503.40.1.el9_5", sourceName: "kernel"},
		{name: "kernel-tools", version: "5.14.0-503.14.1.el9_5", sourceName: "kernel"},
	}}
	got = findings(rocky, nil, rng("kernel-core", "", "5.14.0-503.22.1.el9_5", "", "CVE-2026-0001"),
		rng("kernel-tools", "", "5.14.0-503.22.1.el9_5", "", "CVE-2026-0001"))
	if f := got["CVE-2026-0001 kernel"]; len(got) != 1 || !f.restartFixes || f.installed != "5.14.0-503.14.1.el9_5" || len(f.packages) != 1 {
		t.Errorf("Rocky findings = %+v", got)
	}

	leap := host{platform: mustPlatform(t, "openSUSE Leap", "15.6", ""), kernel: "6.4.0-150600.23.25-default", packages: []installedPackage{
		{name: "kernel-default", version: "6.4.0-150600.23.25.1"},
	}}
	got = findings(leap, nil, rng("kernel-default", "", "6.4.0-150600.23.25.1", "", "CVE-2026-0001"),
		rng("kernel-default", "", "6.4.0-150600.23.30.1", "", "CVE-2026-0002"))
	if len(got) != 1 || got["CVE-2026-0002 kernel-default"].restartFixes {
		t.Errorf("Leap findings = %+v", got)
	}
}

func TestMatchModuleStreams(t *testing.T) {
	h := host{platform: mustPlatform(t, "Rocky Linux", "9.5", ""), packages: []installedPackage{
		{name: "nodejs", version: "1:18.20.4-1.module+el9.4.0+1+a"},
		{name: "php-cli", version: "8.1.30-1.module+el9.5.0+1+a"},
	}}
	got := findings(h, nil,
		rng("nodejs", "", "1:20.18.2-1.module+el9.5.0+2+b", "", "CVE-2026-0001"),
		rng("nodejs", "", "1:18.20.6-1.module+el9.5.0+2+b", "", "CVE-2026-0002"),
		rng("nodejs", "", "1:19.0.0-1.el9", "", "CVE-2026-0003"),
		rng("php-cli", "", "8.2.1-1.module+el9.5.0+2+b", "", "CVE-2026-0004"))
	if _, ok := got["CVE-2026-0002 nodejs"]; !ok || len(got) != 1 {
		t.Errorf("findings = %+v", got)
	}
}
