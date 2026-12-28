package alerts

import (
	"fmt"
	"math"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/osupport"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

const (
	// OSSupportEnding is the alert type for an operating system that soon gets no security updates.
	OSSupportEnding = "host_os_support_ending"

	defaultOSSupportDays = 180
	// noKnownEnd is the number of days left when the end of support is not known.
	noKnownEnd = math.MaxInt32
)

// osSupportCheck compares the days until the end of support with a number of days.
var osSupportCheck = thresholdCheck{
	alertType:        OSSupportEnding,
	resolvedType:     "host_os_support_resolved",
	defaultThreshold: defaultOSSupportDays,
	count: func(h db.Host, _ db.GetPendingUpdateCountsPerHostRow) int {
		if s := osSupportOf(h); s != nil {
			return s.DaysLeft
		}
		return noKnownEnd
	},
	exceeds: func(days, threshold int) bool { return days <= threshold },
	title: func(h string, days int) string {
		if days < 0 {
			return fmt.Sprintf("Operating system of host %s is out of support", h)
		}
		return fmt.Sprintf("Operating system support ends soon on host %s", h)
	},
	message: func(host db.Host, h string, _, _ int) string {
		return describeOSSupport(h, osSupportOf(host))
	},
	resolvedTitle: func(h string) string { return fmt.Sprintf("Operating system of host %s is supported", h) },
	resolvedMessage: func(h string, _, t int) string {
		return fmt.Sprintf("Host \"%s\" has no operating system any more that is out of support or loses it within %d days.", h, t)
	},
	resolvedReason: "Operating system support no longer ends soon",
}

func osSupportOf(h db.Host) *osupport.Support {
	kernel := ""
	if h.KernelVersion != nil {
		kernel = *h.KernelVersion
	}
	return osupport.Default.Lookup(h.OsType, h.OsVersion, kernel, time.Now())
}

func describeOSSupport(host string, s *osupport.Support) string {
	if s == nil {
		return ""
	}
	var msg string
	switch {
	case s.Ended && s.EndsOn == "":
		msg = fmt.Sprintf("Host \"%s\" runs %s, which gets no security updates any more.", host, s.Name)
	case s.Ended:
		msg = fmt.Sprintf("Host \"%s\" runs %s, which has had no security updates since %s.", host, s.Name, s.EndsOn)
	default:
		msg = fmt.Sprintf("Host \"%s\" runs %s, which gets security updates until %s.", host, s.Name, s.EndsOn)
	}
	if s.ExtendedUntil != "" {
		msg += fmt.Sprintf(" Extended support (%s), which usually costs extra, runs until %s.", s.ExtendedName, s.ExtendedUntil)
	}
	return msg
}

// OSSupportWarnDays returns how many days before the end of support a host is reported.
func OSSupportWarnDays(cfg *store.AlertConfigWithUser) int {
	return parseThreshold(cfg, defaultOSSupportDays)
}
