package vulns

import "testing"

func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		scheme     scheme
		a, b       string
		wantResult int
	}{
		{schemeDeb, "3.0.15-1~deb12u1", "3.0.15-1", -1},
		{schemeDeb, "1:9.2p1-2+deb12u3", "9.9p1-1", 1},
		{schemeDeb, "5.2.15-2", "5.2.15-10", -1},
		{schemeDeb, "1.0", "1.0-0", 0},
		{schemeDeb, "1.0a", "1.0+", -1},
		{schemeDeb, "6.8.0-45.45", "6.8.0-100.100", -1},
		{schemeRPM, "1:3.2.2-6.el9_5", "3.9.9-1.el9", 1},
		{schemeRPM, "5.14.0-503.14.1.el9_5", "5.14.0-503.40.1.el9_5", -1},
		{schemeRPM, "1.0~rc1-1", "1.0-1", -1},
		{schemeRPM, "0:1.9.5p2-10.el9_3", "1.9.5p2-10.el9_3", 0},
		{schemeAPK, "3.3.2-r0", "3.3.2-r1", -1},
		{schemeAPK, "1.36.1_rc1-r0", "1.36.1-r0", -1},
		{schemeAPK, "9.9_p2-r0", "9.9-r5", 1},
		{schemeWindows, "10.0.20348.2762", "10.0.20348.2849", -1},
		{schemeWindows, "10.0.26100.10200", "10.0.26100.9999", 1},
	} {
		if got := tc.scheme.compare(tc.a, tc.b); got != tc.wantResult {
			t.Errorf("%s against %s = %d, want %d", tc.a, tc.b, got, tc.wantResult)
		}
		if got := tc.scheme.compare(tc.b, tc.a); got != -tc.wantResult {
			t.Errorf("%s against %s = %d, want %d", tc.b, tc.a, got, -tc.wantResult)
		}
	}
}
