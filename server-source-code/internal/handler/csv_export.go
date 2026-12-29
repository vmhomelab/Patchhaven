package handler

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// csvExport writes a CSV download. With separator=semicolon in the request it writes what Excel
// expects where the comma is the decimal separator, such as in German.
type csvExport struct {
	w         *csv.Writer
	semicolon bool
}

func newCSVExport(w http.ResponseWriter, r *http.Request, name string, header ...string) *csvExport {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="patchhaven-`+name+`-`+time.Now().UTC().Format(time.DateOnly)+`.csv"`)
	// Excel reads a CSV without a BOM in the system's ANSI code page.
	_, _ = w.Write([]byte("\ufeff"))
	c := &csvExport{w: csv.NewWriter(w), semicolon: r.URL.Query().Get("separator") == "semicolon"}
	if c.semicolon {
		c.w.Comma = ';'
	}
	c.row(header...)
	return c
}

func (c *csvExport) row(cells ...string) {
	for i := range cells {
		cells[i] = csvCell(cells[i])
	}
	_ = c.w.Write(cells)
}

// number writes a value with two decimals, or nothing if it is unknown.
func (c *csvExport) number(v *float64) string {
	if v == nil {
		return ""
	}
	s := strconv.FormatFloat(*v, 'f', 2, 64)
	if c.semicolon {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s
}

// csvCell stops a spreadsheet from running a value that a host or the domain reported as a formula.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n", rune(s[0])) {
		return "'" + s
	}
	return s
}

// csvTime writes a time in UTC in a form that spreadsheets recognise as a date.
func csvTime(t pgtype.Timestamp) string {
	if !t.Valid {
		return ""
	}
	return t.Time.UTC().Format(time.DateTime)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
