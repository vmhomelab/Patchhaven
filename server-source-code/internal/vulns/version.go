package vulns

import (
	"strconv"
	"strings"
)

// compareDeb compares two Debian versions, [epoch:]upstream[-revision], as dpkg does.
func compareDeb(a, b string) int {
	ea, va, ra := splitDeb(a)
	eb, vb, rb := splitDeb(b)
	if ea != eb {
		return cmpInt(ea, eb)
	}
	if c := compareDebPart(va, vb); c != 0 {
		return c
	}
	return compareDebPart(ra, rb)
}

func splitDeb(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if e, rest, ok := strings.Cut(v, ":"); ok {
		if n, err := strconv.Atoi(e); err == nil {
			epoch, v = n, rest
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// debOrder ranks a character: "~" before the end of the string, letters before the rest.
func debOrder(s string, i int) int {
	if i >= len(s) || isDigit(s[i]) {
		return 0
	}
	switch c := s[i]; {
	case c == '~':
		return -1
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	default:
		return int(c) + 256
	}
}

func compareDebPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if x, y := debOrder(a, i), debOrder(b, j); x != y {
				return cmpInt(x, y)
			}
			i++
			j++
		}
		na, nb := "", ""
		na, i = digitsAt(a, i)
		nb, j = digitsAt(b, j)
		if c := compareNumbers(na, nb); c != 0 {
			return c
		}
	}
	return 0
}

func digitsAt(s string, i int) (string, int) {
	if i >= len(s) {
		return "", i
	}
	end := i
	for end < len(s) && isDigit(s[end]) {
		end++
	}
	return s[i:end], end
}

// compareNumbers compares digit strings of any length.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmpInt(len(a), len(b))
	}
	return strings.Compare(a, b)
}

// compareBuild compares dotted Windows builds such as 10.0.20348.2762.
func compareBuild(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(x), len(y)) {
		p, q := "", ""
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if c := compareNumbers(p, q); c != 0 {
			return c
		}
	}
	return 0
}
