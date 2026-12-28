package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

type auditFixture struct {
	*patchScriptFixture
	h      *AuditLogsHandler
	router chi.Router
}

func newAuditFixture(t *testing.T) *auditFixture {
	f := newPatchScriptFixture(t)
	f.exec(`INSERT INTO users (id, username, email, password_hash, updated_at) VALUES ('u1', 'anna', 'anna@example.com', 'x', NOW()), ('u2', 'ben', 'ben@example.com', 'x', NOW())`)
	h := NewAuditLogsHandler(f.d, store.NewAuditLogsStore(f.d), slog.New(slog.NewTextHandler(io.Discard, nil)))
	return &auditFixture{f, h, chi.NewRouter()}
}

// on registers a handler that runs the statement and answers with the status.
func (f *auditFixture) on(method, path string, status int, sql string, args ...any) {
	f.router.With(f.h.RecordChanges).MethodFunc(method, "/api/v1"+path, func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			status = http.StatusRequestEntityTooLarge
		}
		if sql != "" {
			f.exec(sql, args...)
		}
		w.WriteHeader(status)
	})
}

func (f *auditFixture) send(method, path, body string) int {
	r := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.UserIDKey, "u1")))
	return w.Code
}

func (f *auditFixture) list(query string) (entries []map[string]any, total int) {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.h.List(w, httptest.NewRequest("GET", "/audit-logs?"+query, nil))
	var out struct {
		Entries []map[string]any
		Total   int
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
		f.t.Fatalf("list %s = %d %s", query, w.Code, w.Body)
	}
	return out.Entries, out.Total
}

func TestRecordChanges(t *testing.T) {
	f := newAuditFixture(t)
	host, second := f.host("Debian"), f.host("Debian")
	f.exec(`UPDATE hosts SET friendly_name = CASE id WHEN $1 THEN 'db01' ELSE 'web01' END`, host)
	f.exec(`INSERT INTO host_groups (id, name, updated_at) VALUES ('g1', 'Production', NOW())`)

	for name, tt := range map[string]struct {
		method, route, path, body, sql string
		event, target                  string
		details                        map[string]any
	}{
		"old and new value, without what the agent changed": {
			method: "PATCH", route: "/hosts/{hostId}/friendly-name", path: "/hosts/" + host + "/friendly-name", body: `{"friendly_name":"db02"}`,
			sql:   `UPDATE hosts SET friendly_name = 'db02', kernel_version = '6' WHERE friendly_name = 'db01'`,
			event: "host_renamed", target: "db01",
			details: map[string]any{"friendly_name": "db02", "host_id": host, "host_name": "db01", "changes": map[string]any{"friendly_name": map[string]any{"from": "db01", "to": "db02"}}},
		},
		"secrets only by name": {
			method: "PUT", route: "/auth/oidc/settings", path: "/auth/oidc/settings", body: `{"oidc_client_secret":"hunter2"}`,
			sql:     `UPDATE settings SET oidc_client_secret = 'hunter2', oidc_enabled = true`,
			event:   "sso_settings_updated",
			details: map[string]any{"changes": map[string]any{"oidc_client_secret": map[string]any{}, "oidc_enabled": map[string]any{"from": false, "to": true}}},
		},
		"created": {
			method: "POST", route: "/auth/admin/users", path: "/auth/admin/users", body: `{"username":"carl","password":"hunter2","role":"user"}`,
			event: "user_created", target: "carl", details: map[string]any{"username": "carl", "role": "user"},
		},
		"deleted user keeps the name": {
			method: "DELETE", route: "/auth/admin/users/{userId}", path: "/auth/admin/users/u2", sql: `DELETE FROM users WHERE id = 'u2'`,
			event: "user_deleted", target: "ben",
		},
		"several hosts and their groups": {
			method: "PUT", route: "/hosts/bulk/groups", path: "/hosts/bulk/groups", body: `{"hostIds":["` + host + `","` + second + `"],"groupIds":["g1"]}`,
			event: "host_groups_assigned", details: map[string]any{"count": 2.0, "host_groups": []any{"Production"}},
		},
		"a route nobody named": {
			method: "POST", route: "/something/new/{id}", path: "/something/new/7", event: "other_change",
			details: map[string]any{"request": "POST /something/new/{id}"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.exec(`DELETE FROM audit_logs`)
			f.exec(`UPDATE hosts SET friendly_name = 'db01' WHERE id = $1`, host)
			f.on(tt.method, tt.route, http.StatusOK, tt.sql)
			if code := f.send(tt.method, tt.path, tt.body); code != http.StatusOK {
				t.Fatalf("status = %d", code)
			}
			entries, _ := f.list("")
			if len(entries) != 1 {
				t.Fatalf("entries = %v", entries)
			}
			e := entries[0]
			target, _ := e["target_name"].(string)
			if e["event"] != tt.event || target != tt.target || e["user_name"] != "anna" || e["success"] != true {
				t.Errorf("entry = %v", e)
			}
			details, _ := e["details"].(map[string]any)
			if names, ok := details["host_names"].([]any); ok {
				if !reflect.DeepEqual(names, []any{"db01", "web01"}) {
					t.Errorf("host names = %v", names)
				}
				delete(details, "host_names")
			}
			if len(details)+len(tt.details) > 0 && !reflect.DeepEqual(details, tt.details) {
				t.Errorf("details = %v, want %v", details, tt.details)
			}
		})
	}
}

func TestRecordChangesLeavesOut(t *testing.T) {
	f := newAuditFixture(t)
	f.on("POST", "/hosts/create", http.StatusBadRequest, "")
	f.on("POST", "/auth/heartbeat", http.StatusOK, "")
	f.on("GET", "/hosts", http.StatusOK, "")
	f.router.With(f.h.RecordChanges).Post("/api/v1/own", func(w http.ResponseWriter, r *http.Request) {
		if err := f.h.audit.Record(r.Context(), newAuditEntry(r, "own_event", "u1", "", true, map[string]any{"name": "mine"})); err != nil {
			t.Error(err)
		}
	})
	f.send("POST", "/hosts/create", `{"friendly_name":"x"}`)
	f.send("POST", "/auth/heartbeat", "")
	f.send("GET", "/hosts", "")
	f.send("POST", "/own", "")
	if entries, total := f.list(""); total != 1 || entries[0]["event"] != "own_event" || entries[0]["target_name"] != "mine" {
		t.Errorf("entries = %v", entries)
	}
}

// The handler gets the whole body, and the error of a body limit that was set before.
func TestRecordChangesKeepsBody(t *testing.T) {
	f := newAuditFixture(t)
	body := bytes.Repeat([]byte("x"), maxAuditBody*2)
	var got int
	var gotErr error
	h := f.h.RecordChanges(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		got, gotErr = len(b), err
	}))
	for _, limit := range []int64{0, 1000, maxAuditBody + 10} {
		r := httptest.NewRequest("POST", "/x", bytes.NewReader(body))
		if limit > 0 {
			r.Body = http.MaxBytesReader(nil, r.Body, limit)
		}
		h.ServeHTTP(httptest.NewRecorder(), r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, chi.NewRouteContext())))
		if limit == 0 && (got != len(body) || gotErr != nil) || limit > 0 && (int64(got) != limit || gotErr == nil) {
			t.Errorf("limit %d: read %d bytes, error %v", limit, got, gotErr)
		}
	}
}

func TestRecordChangesByAPIToken(t *testing.T) {
	f := newAuditFixture(t)
	host := f.host("Debian")
	f.on("DELETE", "/api/hosts/{id}", http.StatusOK, `DELETE FROM hosts`)
	r := httptest.NewRequest("DELETE", "/api/v1/api/hosts/"+host, nil)
	f.router.ServeHTTP(httptest.NewRecorder(), r.WithContext(context.WithValue(r.Context(), middleware.ApiTokenKey, &db.AutoEnrollmentToken{TokenName: "Ansible"})))
	if entries, _ := f.list(""); len(entries) != 1 || entries[0]["user_name"] != "API token Ansible" || entries[0]["target_name"] != host {
		t.Errorf("entries = %v", entries)
	}
}

func TestListAuditLogs(t *testing.T) {
	f := newAuditFixture(t)
	f.exec(`INSERT INTO audit_logs (id, event, user_name, target_name, details, success, created_at) VALUES
		('1', 'host_deleted', 'anna', 'db01', '{"host_id":"h"}', true, '2026-01-01 10:00'),
		('2', 'host_renamed', 'ben', 'web01', 'not json', true, '2026-01-02 10:00'),
		('3', 'user_tfa_reset', 'anna', 'ben', NULL, false, '2026-01-03 10:00')`)
	for query, want := range map[string]string{
		"":                                  "321",
		"limit=1":                           "3",
		"limit=1&offset=1":                  "2",
		"user=anna":                         "31",
		"event=host_renamed":                "2",
		"search=HOST+del":                   "1",
		"search=100%25":                     "",
		"since=2026-01-02T00:00:00Z":        "32",
		"until=2026-01-02T12:00:00%2B02:00": "1",
	} {
		entries, total := f.list(query)
		got := ""
		for _, e := range entries {
			got += e["id"].(string)
		}
		if got != want {
			t.Errorf("%q = %q, want %q", query, got, want)
		}
		if strings.HasPrefix(query, "limit") && total != 3 {
			t.Errorf("%q: total = %d", query, total)
		}
	}
	w := httptest.NewRecorder()
	f.h.List(w, httptest.NewRequest("GET", "/audit-logs?since="+url.QueryEscape("yesterday"), nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad date = %d", w.Code)
	}
	w = httptest.NewRecorder()
	f.h.Filters(w, httptest.NewRequest("GET", "/audit-logs/filters", nil))
	if got := strings.TrimSpace(w.Body.String()); got != `{"events":["host_deleted","host_renamed","user_tfa_reset"],"users":["anna","ben"]}` {
		t.Errorf("filters = %s", got)
	}
}

// Every request that the tables name must exist, and every kind of thing must be readable.
func TestAuditTables(t *testing.T) {
	f := newAuditFixture(t)
	src, err := os.ReadFile("../server/router.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]bool{}
	for _, m := range regexp.MustCompile(`\.(Post|Put|Patch|Delete)\("([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		routes[strings.ToUpper(m[1])+" "+m[2]] = true
	}
	routes["DELETE /api/hosts/{id}"] = true // in a sub-router
	for pattern, route := range auditRoutes {
		if !routes[pattern] {
			t.Errorf("no such route: %s", pattern)
		}
		if _, ok := auditSubjects[route.subject]; !ok && route.subject != "" {
			t.Errorf("%s: no such subject: %s", pattern, route.subject)
		}
		if route.param != "" && route.param != "self" && !strings.Contains(pattern, "{"+route.param+"}") {
			t.Errorf("%s: no parameter %s", pattern, route.param)
		}
	}
	for pattern := range auditIgnored {
		if !routes[pattern] {
			t.Errorf("no such route: %s", pattern)
		}
	}
	var logs bytes.Buffer
	f.h.log = slog.New(slog.NewTextHandler(&logs, nil))
	for _, subject := range auditSubjects {
		f.h.auditRows(context.Background(), subject, []string{"x"})
	}
	if logs.Len() > 0 {
		t.Error(logs.String())
	}
}
