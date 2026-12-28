package alerts

import (
	"slices"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/osupport"
)

func TestOSSupportCheck_ExceededHosts(t *testing.T) {
	t.Parallel()
	host := func(id, osType, version string) db.Host {
		return db.Host{ID: id, Status: "active", OsType: osType, OsVersion: version}
	}
	hosts := []db.Host{
		host("ended", "CentOS Linux", "7 (Core)"),
		host("years-left", "Windows", "Server 2025 (24H2)"),
		host("rolling", "Arch Linux", "rolling"),
	}
	if got := exceededHostIDs(hosts, nil, osSupportCheck, 180); !slices.Equal(got, []string{"ended"}) {
		t.Errorf("exceeded = %v, want [ended]", got)
	}
	for days, want := range map[int]bool{-1: true, 0: true, 180: true, 181: false, noKnownEnd: false} {
		if got := osSupportCheck.isExceeded(days, 180); got != want {
			t.Errorf("isExceeded(%d) = %v, want %v", days, got, want)
		}
	}
}

func TestDescribeOSSupport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		support osupport.Support
		want    string
	}{
		{
			osupport.Support{Name: "Ubuntu 22.04", EndsOn: "2027-06-01", ExtendedName: "Expanded Security Maintenance", ExtendedUntil: "2032-04-21"},
			`Host "web" runs Ubuntu 22.04, which gets security updates until 2027-06-01. Extended support (Expanded Security Maintenance), which usually costs extra, runs until 2032-04-21.`,
		},
		{osupport.Support{Name: "CentOS Linux 7", EndsOn: "2024-06-30", Ended: true}, `Host "web" runs CentOS Linux 7, which has had no security updates since 2024-06-30.`},
		{osupport.Support{Name: "Mageia 5", Ended: true}, `Host "web" runs Mageia 5, which gets no security updates any more.`},
	} {
		if got := describeOSSupport("web", &tc.support); got != tc.want {
			t.Errorf("got  %s\nwant %s", got, tc.want)
		}
	}
}
