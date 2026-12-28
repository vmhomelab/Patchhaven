package packages

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"patchmon-agent/pkg/models"

	"github.com/sirupsen/logrus"
)

func TestParseDpkgInstallMeta(t *testing.T) {
	dir := t.TempDir()
	when := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	for _, name := range []string{"bash.list", "libc6:amd64.list"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	meta := parseDpkgInstallMeta("bash\tamd64\tbash\t5.2.15-2\tMatthias Klose <doko@debian.org>\nlibc6\tamd64\tglibc\t2.36-9\tGNU Libc Maintainers <x@y>\ngone\tall\t\t\t\nbroken\n", dir)
	want := installMeta{installedAt: "2025-03-04T05:06:07Z", publisher: "Matthias Klose", sourceName: "bash", sourceVersion: "5.2.15-2"}
	if meta["bash"] != want {
		t.Errorf("bash = %+v", meta["bash"])
	}
	if meta["libc6"].installedAt != want.installedAt {
		t.Errorf("multiarch package has no date: %+v", meta["libc6"])
	}
	if meta["libc6"].sourceName != "glibc" || meta["libc6"].sourceVersion != "2.36-9" {
		t.Errorf("libc6 = %+v", meta["libc6"])
	}
	if got, ok := meta["gone"]; !ok || got != (installMeta{}) {
		t.Errorf("gone = %+v, %v", got, ok)
	}
	if len(meta) != 3 {
		t.Errorf("parsed %d packages, want 3", len(meta))
	}
}

func TestParseEpochInstallMetaKeepsNewest(t *testing.T) {
	meta := parseEpochInstallMeta("kernel-core\t1700000000\tFedora Project\tkernel-5.14.0-503.el9.src.rpm\nkernel-core\t1600000000\tOld\told-1-1.src.rpm\ngpg-pubkey\t(none)\t(none)\t(none)\nfreebsd\t0\tx@y\n")
	if want := (installMeta{installedAt: "2023-11-14T22:13:20Z", publisher: "Fedora Project", sourceName: "kernel"}); meta["kernel-core"] != want {
		t.Errorf("kernel-core = %+v", meta["kernel-core"])
	}
	if meta["gpg-pubkey"] != (installMeta{}) {
		t.Errorf("gpg-pubkey = %+v", meta["gpg-pubkey"])
	}
}

func TestPacmanInstallMeta(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bash-5.2-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	desc := "%NAME%\nbash\n\n%VERSION%\n5.2-1\n\n%INSTALLDATE%\n1700000000\n\n%PACKAGER%\nA Person <a@archlinux.org>\n"
	if err := os.WriteFile(filepath.Join(dir, "bash-5.2-1", "desc"), []byte(desc), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := pacmanInstallMeta(dir)
	if err != nil {
		t.Fatal(err)
	}
	pkgs := []models.Package{{Name: "bash"}, {Name: "other"}}
	applyInstallMeta(pkgs, meta)
	if pkgs[0].InstalledAt != "2023-11-14T22:13:20Z" || pkgs[0].Publisher != "A Person" {
		t.Errorf("bash = %+v", pkgs[0])
	}
	if pkgs[1].InstalledAt != "" {
		t.Errorf("unknown package got a date: %+v", pkgs[1])
	}
}

func TestNormalizeInstallDate(t *testing.T) {
	for in, want := range map[string]string{
		"2024-02-29": "2024-02-29", "20240229": "2024-02-29", "2024-02-30": "",
		"installed": "", "3/4/2024": "", "": "",
	} {
		if got := normalizeInstallDate(in); got != want {
			t.Errorf("normalizeInstallDate(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAPKInstallMeta(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "installed")
	content := "C:Q1abc=\nP:libcrypto3\nV:3.3.2-r0\no:openssl\nF:usr/lib\nR:libcrypto.so.3\n\nP:busybox\nV:1.36.1-r29\no:busybox\n\no:stray\n"
	if err := os.WriteFile(db, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := apkInstallMeta([]string{filepath.Join(dir, "missing"), db})
	if err != nil {
		t.Fatal(err)
	}
	if len(meta) != 2 {
		t.Errorf("parsed %d packages, want 2", len(meta))
	}
	pkgs := []models.Package{{Name: "libcrypto3", CurrentVersion: "3.3.2-r0"}, {Name: "busybox", CurrentVersion: "1.36.1-r29"}}
	applyInstallMeta(pkgs, meta)
	// A source of the same name goes without saying.
	if pkgs[0].SourceName != "openssl" || pkgs[1].SourceName != "" {
		t.Errorf("sources = %q, %q", pkgs[0].SourceName, pkgs[1].SourceName)
	}
	if _, err := apkInstallMeta([]string{filepath.Join(dir, "missing")}); err == nil {
		t.Error("no error without a database")
	}
}

func TestApplyInstallMetaOmitsSameSourceVersion(t *testing.T) {
	pkgs := []models.Package{{Name: "libssl3", CurrentVersion: "3.0.15-1"}, {Name: "bash", CurrentVersion: "5.2.15-2+b7"}}
	applyInstallMeta(pkgs, map[string]installMeta{
		"libssl3": {sourceName: "openssl", sourceVersion: "3.0.15-1"},
		"bash":    {sourceName: "bash", sourceVersion: "5.2.15-2"},
	})
	if pkgs[0].SourceName != "openssl" || pkgs[0].SourceVersion != "" {
		t.Errorf("libssl3 = %+v", pkgs[0])
	}
	if pkgs[1].SourceName != "" || pkgs[1].SourceVersion != "5.2.15-2" {
		t.Errorf("bash = %+v", pkgs[1])
	}
}

func TestSourceRPMName(t *testing.T) {
	for in, want := range map[string]string{
		"openssl-3.2.2-6.el9_5.1.src.rpm":        "openssl",
		"python3.11-cryptography-37-2.nosrc.rpm": "python3.11-cryptography",
		"(none)":                                 "", "": "", "odd-1.src.rpm": "",
	} {
		if got := sourceRPMName(in); got != want {
			t.Errorf("sourceRPMName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDropRemovedPackages(t *testing.T) {
	out := "installed bash 5.2 GNU shell\n The shell.\n\nconfig-files libssl1.1 1.1.1w-0 Old library\n Its text.\n .\ntriggers-pending man-db 2.11 Manuals\nnot-installed foo  \n"
	got := NewAPTManager(logrus.New(), CacheRefreshConfig{}).parseInstalledPackages(dropRemovedPackages(out))
	if len(got) != 2 || got["bash"].CurrentVersion != "5.2" || got["man-db"].CurrentVersion != "2.11" {
		t.Errorf("packages = %+v", got)
	}
	if got["bash"].Description != "GNU shell\nThe shell." {
		t.Errorf("description = %q", got["bash"].Description)
	}
}
