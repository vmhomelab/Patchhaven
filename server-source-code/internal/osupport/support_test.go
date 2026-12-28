package osupport

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var today = time.Date(2026, 12, 28, 23, 30, 0, 0, time.UTC)

func TestLookup(t *testing.T) {
	t.Parallel()
	c := newCatalog("")
	win11 := "10.0.26100.4652 Build 26100.4652"
	for _, tc := range []struct{ os, version, kernel, name, endsOn string }{
		{"Ubuntu", "22.04.5 LTS (Jammy Jellyfish)", "", "Ubuntu 22.04", "2027-06-01"},
		{"Ubuntu", "25.10 (Questing Quokka)", "", "Ubuntu 25.10", "2026-07-09"},
		{"Debian GNU/Linux", "12 (bookworm)", "", "Debian 12", "2028-06-30"},
		{"Debian GNU/Linux", "14 (forky)", "", "", ""},
		{"Red Hat Enterprise Linux", "9.4 (Plow)", "", "Red Hat Enterprise Linux 9", "2032-05-31"},
		{"CentOS Linux", "7 (Core)", "", "CentOS Linux 7", "2024-06-30"},
		{"CentOS Stream", "9", "", "CentOS Stream 9", "2027-05-31"},
		{"Alpine Linux", "3.21.3", "", "Alpine Linux 3.21", "2026-11-01"},
		{"Alpine Linux", "3.99.0", "", "", ""},
		{"SLES", "15-SP6", "", "SUSE Linux Enterprise Server 15.6", "2025-12-31"},
		{"SLES", "15.7", "", "SUSE Linux Enterprise Server 15.7", "2031-07-31"},
		{"openSUSE Leap", "15.6", "", "openSUSE Leap 15.6", "2026-04-30"},
		{"FreeBSD", "14.4-RELEASE-p2", "", "FreeBSD 14.4", "2026-12-31"},
		{"Arch Linux", "rolling", "", "", ""},
		{"Univention Corporate Server", "5.2-7 errata606", "", "", ""},
		{"", "", "", "", ""},

		{"Windows", "Server 2016 (1607)", "10.0.14393.1 Build 14393.1", "Windows Server 2016", "2027-01-12"},
		{"Windows", "Server 2025 (24H2)", win11, "Windows Server 2025", "2034-11-14"},
		{"Windows", "Server 23H2", "10.0.25398.1 Build 25398.1", "Windows Server 23H2", "2026-05-12"},
		{"Windows", "24H2", win11, "Windows 11 24H2 (Home and Pro)", "2026-10-13"},
		{"Windows", "22H2", "10.0.19045.1 Build 19045.1", "Windows 10 22H2", "2025-10-14"},
		{"Windows", "22H2", "10.0.22621.1 Build 22621.1", "Windows 11 22H2 (Home and Pro)", "2024-10-08"},
		{"Windows", "21H2", "10.0.20348.1 Build 20348.1", "", ""},
		{"Windows", "24H2", "", "", ""},
		{"Windows", "Unknown", "", "", ""},
	} {
		got := c.Lookup(tc.os, tc.version, tc.kernel, today)
		if got == nil {
			got = &Support{}
		}
		if got.Name != tc.name || got.EndsOn != tc.endsOn {
			t.Errorf("Lookup(%q, %q) = %q until %q, want %q until %q", tc.os, tc.version, got.Name, got.EndsOn, tc.name, tc.endsOn)
		}
	}
}

func TestLookup_Days(t *testing.T) {
	t.Parallel()
	c := newCatalog("")
	on := func(day string) *Support {
		now, err := time.Parse(time.DateOnly, day)
		if err != nil {
			t.Fatal(err)
		}
		return c.Lookup("Ubuntu", "22.04", "", now.Add(23*time.Hour))
	}
	if s := on("2027-05-31"); s.DaysLeft != 1 || s.Ended {
		t.Errorf("day before = %+v", s)
	}
	if s := on("2027-06-01"); s.DaysLeft != 0 || s.Ended {
		t.Errorf("last day = %+v", s)
	}
	s := on("2027-06-02")
	if s.DaysLeft != -1 || !s.Ended {
		t.Errorf("day after = %+v", s)
	}
	if s.ExtendedName != "Expanded Security Maintenance" || s.ExtendedUntil != "2032-04-21" {
		t.Errorf("extended support = %+v", s)
	}
	if s := on("2032-04-22"); s.ExtendedName != "" || s.ExtendedUntil != "" {
		t.Errorf("extended support that ended is still shown: %+v", s)
	}
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ubuntu/":
			// The shape of the endoflife.date API v1, with a field that has no date.
			_, _ = fmt.Fprint(w, `{"schema_version":"1.2.0","result":{"name":"ubuntu","label":"Ubuntu","labels":{"eoas":"x","eol":"y","eoes":null},
				"releases":[{"name":"22.04","isEol":false,"eolFrom":"2027-07-01","latest":{"name":"22.04.5"}},{"name":"20.04","isEol":true,"eolFrom":null}]}}`)
		case "/debian/":
			_, _ = fmt.Fprint(w, `{"result":{"releases":[]}}`)
		default:
			_, _ = fmt.Fprintf(w, `{"result":{"releases":[{"name":"1","isEol":false,"eolFrom":null}]}}`)
		}
	}))
	defer srv.Close()

	c := newCatalog(srv.URL + "/")
	err := c.refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), "debian") {
		t.Errorf("err = %v, want one about debian", err)
	}
	if s := c.Lookup("Ubuntu", "22.04", "", today); s == nil || s.EndsOn != "2027-07-01" {
		t.Errorf("new date not used: %+v", s)
	}
	if s := c.Lookup("Ubuntu", "20.04", "", today); s == nil || !s.Ended || s.EndsOn != "" {
		t.Errorf("ended on an unknown day = %+v", s)
	}
	if s := c.Lookup("Debian GNU/Linux", "12", "", today); s == nil || s.EndsOn != "2028-06-30" {
		t.Errorf("an empty answer must not replace the known dates: %+v", s)
	}
	if s := c.Lookup("Fedora Linux", "1", "", today); s != nil {
		t.Errorf("a release without an end = %+v, want nil", s)
	}
}
