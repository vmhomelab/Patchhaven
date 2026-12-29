package handler

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/activedirectory"
	"github.com/PatchMon/PatchMon/server-source-code/internal/activedirectory/adtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

func filetimeDaysAgo(days int) string {
	return strconv.FormatInt(time.Now().AddDate(0, 0, -days).Unix()*1e7+116444736000000000, 10)
}

func newADFixture(t *testing.T) (*patchScriptFixture, *adtest.Server, map[string]any) {
	t.Setenv("SESSION_SECRET", "test")
	f := newPatchScriptFixture(t)
	perms := store.NewPermissionsStore(f.d)
	if err := perms.UpsertRole(context.Background(), &models.RolePermission{Role: "boss", CanViewHosts: true, CanManageSettings: true}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ad-web", "ad-twin1", "ad-twin2"} {
		name := strings.TrimRight(strings.TrimPrefix(id, "ad-"), "12")
		if _, err := f.d.Exec(context.Background(), `INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key) VALUES ($1, $1, $2, 'windows', '1', NOW(), $1, $1)`, id, name); err != nil {
			t.Fatal(err)
		}
	}
	enc, err := util.NewEncryption()
	if err != nil {
		t.Fatal(err)
	}
	h := NewActiveDirectoryHandler(f.d, perms, store.NewAuditLogsStore(f.d), enc, activedirectory.New(enc), slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.router.Get("/ad", h.Get)
	f.router.Get("/ad/computers", h.ListComputers)
	f.router.Get("/ad/export", h.ExportComputers)
	f.router.Get("/ad/hosts/{hostId}", h.GetHost)
	f.router.Put("/ad/hosts/{hostId}", h.SetHost)
	f.router.Post("/ad/refresh", h.Refresh)
	f.router.Get("/ad/groups", h.GetGroups)
	f.router.Put("/ad/groups", h.SetGroups)
	f.router.Put("/ad/connection", h.SaveConnection)
	f.router.Delete("/ad/connection", h.DeleteConnection)
	srv := adtest.New(
		t,
		adtest.Computer("web", map[string]string{"lastLogonTimestamp": filetimeDaysAgo(2), "description": "Intranet"}),
		adtest.Computer("twin", map[string]string{"lastLogonTimestamp": filetimeDaysAgo(2)}),
		adtest.Computer("alone", map[string]string{"lastLogonTimestamp": filetimeDaysAgo(5), "description": "100% forgotten"}),
		adtest.Computer("laptop", map[string]string{"lastLogonTimestamp": filetimeDaysAgo(1), "operatingSystem": "Windows 11 Pro"}),
		adtest.Computer("old", map[string]string{"lastLogonTimestamp": filetimeDaysAgo(200)}),
		adtest.Computer("off", map[string]string{"lastLogonTimestamp": filetimeDaysAgo(1), "userAccountControl": "4098"}),
	)
	return f, srv, map[string]any{"host": "127.0.0.1", "port": srv.Port, "username": adtest.Username, "password": adtest.Password, "cert_fingerprint": srv.Fingerprint}
}

func adNames(body map[string]any) string {
	var names []string
	items, _ := body["items"].([]any)
	for _, it := range items {
		names = append(names, it.(map[string]any)["name"].(string))
	}
	return strings.Join(names, " ")
}

func TestActiveDirectoryConnection(t *testing.T) {
	f, srv, body := newADFixture(t)
	if got := f.want(http.StatusOK, "GET", "/ad", "boss", nil); got["connected"] != false {
		t.Fatalf("status = %v", got)
	}
	with := func(field string, value any) map[string]any {
		changed := maps.Clone(body)
		changed[field] = value
		return changed
	}
	cert, _ := f.want(http.StatusConflict, "PUT", "/ad/connection", "boss", with("cert_fingerprint", ""))["certificate"].(map[string]any)
	if cert["fingerprint"] != srv.Fingerprint {
		t.Fatalf("certificate = %v", cert)
	}
	for field, value := range map[string]any{"host": "ldaps://dc", "port": 70000, "username": " ", "password": "", "cert_fingerprint": "x", "base_dn": "Servers"} {
		f.want(http.StatusBadRequest, "PUT", "/ad/connection", "boss", with(field, value))
	}
	f.want(http.StatusBadGateway, "PUT", "/ad/connection", "boss", with("password", "wrong"))
	f.want(http.StatusOK, "PUT", "/ad/connection", "boss", body)

	// The saved password stays, but only goes to the same server and account.
	f.want(http.StatusOK, "PUT", "/ad/connection", "boss", with("password", ""))
	moved := with("password", "")
	moved["username"] = "other@ad.lab.test"
	f.want(http.StatusBadRequest, "PUT", "/ad/connection", "boss", moved)

	got := f.want(http.StatusOK, "GET", "/ad", "boss", nil)
	if got["computers"] != 6.0 || got["linked"] != 1.0 || got["missing"] != 3.0 || got["missing_inactive"] != 2.0 {
		t.Errorf("status = %v", got)
	}
	conn, _ := got["connection"].(map[string]any)
	if conn["username"] != adtest.Username || conn["password"] != nil {
		t.Errorf("connection = %v", conn)
	}
	if got := f.want(http.StatusOK, "GET", "/ad", "viewer", nil); got["connection"] != nil {
		t.Errorf("a viewer sees the connection: %v", got)
	}
	if saved, err := f.d.Queries.GetADConnection(context.Background()); err != nil || strings.Contains(saved.Password, adtest.Password) {
		t.Errorf("password in the database = %q, %v", saved.Password, err)
	}

	srv.Mu.Lock()
	srv.Refusal = "data 775"
	srv.Mu.Unlock()
	f.want(http.StatusBadGateway, "POST", "/ad/refresh", "boss", nil)
	if got := f.want(http.StatusOK, "GET", "/ad", "boss", nil); got["last_error"] != "the account is locked" || got["computers"] != 6.0 {
		t.Errorf("status = %v", got)
	}
	f.want(http.StatusNoContent, "DELETE", "/ad/connection", "boss", nil)
	if got := f.want(http.StatusOK, "GET", "/ad/computers", "boss", nil); got["total"] != 0.0 {
		t.Errorf("computers = %v", got)
	}
}

func TestActiveDirectoryComputers(t *testing.T) {
	f, _, body := newADFixture(t)
	if got := f.want(http.StatusOK, "GET", "/ad/hosts/ad-web", "viewer", nil); got["connected"] != false {
		t.Fatalf("host = %v", got)
	}
	f.want(http.StatusOK, "PUT", "/ad/connection", "boss", body)
	for query, want := range map[string]string{
		"":                                  "ALONE LAPTOP TWIN",
		"?kind=server":                      "ALONE TWIN",
		"?kind=client":                      "LAPTOP",
		"?kind=other":                       "",
		"?inactive=true":                    "ALONE LAPTOP OFF OLD TWIN",
		"?all=true":                         "ALONE LAPTOP TWIN WEB",
		"?all=true&search=INTRA":            "WEB",
		"?search=100%25":                    "ALONE",
		"?sort=lastLogon&dir=desc":          "LAPTOP TWIN ALONE",
		"?sort=name&dir=desc":               "TWIN LAPTOP ALONE",
		"?limit=1&page=2":                   "LAPTOP",
		"?limit=1&page=9223372036854775807": "",
	} {
		if got := adNames(f.want(http.StatusOK, "GET", "/ad/computers"+query, "viewer", nil)); got != want {
			t.Errorf("%q lists %q, want %q", query, got, want)
		}
	}

	export := func(query string) string {
		t.Helper()
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, httptest.NewRequest("GET", "/ad/export"+query, nil))
		var got []string
		for _, row := range readCSV(t, w.Body.String(), ',') {
			got = append(got, row["Computer"]+":"+row["Agent"]+":"+row["Host"]+":"+row["Inactive"])
		}
		return strings.Join(got, " ")
	}
	if got := export("?limit=1"); got != "ALONE:no::no LAPTOP:no::no TWIN:not clear:ad-twin1, ad-twin2:no" {
		t.Errorf("export = %q", got)
	}
	if got := export("?all=true&inactive=true"); got != "ALONE:no::no LAPTOP:no::no OFF:no::yes OLD:no::yes TWIN:not clear:ad-twin1, ad-twin2:no WEB:yes:ad-web:no" {
		t.Errorf("full export = %q", got)
	}
}

func TestActiveDirectoryHost(t *testing.T) {
	f, _, body := newADFixture(t)
	f.want(http.StatusOK, "PUT", "/ad/connection", "boss", body)
	host := func(id string) (mode, computer string, candidates []any) {
		t.Helper()
		got := f.want(http.StatusOK, "GET", "/ad/hosts/"+id, "viewer", nil)
		if c, ok := got["computer"].(map[string]any); ok {
			computer = c["name"].(string)
		}
		return got["mode"].(string), computer, got["candidates"].([]any)
	}
	if mode, computer, _ := host("ad-web"); mode != "auto" || computer != "WEB" {
		t.Errorf("web = %s %q", mode, computer)
	}
	_, computer, candidates := host("ad-twin1")
	if computer != "" || len(candidates) != 1 {
		t.Fatalf("twin1 = %q, %v", computer, candidates)
	}
	twin := candidates[0].(map[string]any)["id"]
	f.want(http.StatusOK, "PUT", "/ad/hosts/ad-twin1", "boss", map[string]any{"mode": "computer", "computer_id": twin})
	if mode, computer, _ := host("ad-twin1"); mode != "computer" || computer != "TWIN" {
		t.Errorf("twin1 = %s %q", mode, computer)
	}
	if _, computer, candidates := host("ad-twin2"); computer != "" || len(candidates) != 0 {
		t.Errorf("twin2 = %q, %v", computer, candidates)
	}
	f.want(http.StatusConflict, "PUT", "/ad/hosts/ad-twin2", "boss", map[string]any{"mode": "computer", "computer_id": twin})
	f.want(http.StatusBadRequest, "PUT", "/ad/hosts/ad-twin2", "boss", map[string]any{"mode": "computer", "computer_id": "x"})
	f.want(http.StatusBadRequest, "PUT", "/ad/hosts/ad-twin2", "boss", map[string]any{"mode": "x"})
	f.want(http.StatusOK, "PUT", "/ad/hosts/ad-web", "boss", map[string]any{"mode": "none"})
	if mode, computer, _ := host("ad-web"); mode != "none" || computer != "" {
		t.Errorf("web = %s %q", mode, computer)
	}
	f.want(http.StatusOK, "PUT", "/ad/hosts/ad-twin1", "boss", map[string]any{"mode": "auto"})
	if mode, _, candidates := host("ad-twin1"); mode != "auto" || len(candidates) != 1 {
		t.Errorf("twin1 = %s, %v", mode, candidates)
	}
	f.want(http.StatusNotFound, "GET", "/ad/hosts/gone", "viewer", nil)
	f.want(http.StatusNotFound, "PUT", "/ad/hosts/gone", "boss", map[string]any{"mode": "none"})
}

func TestActiveDirectoryGroups(t *testing.T) {
	f, srv, body := newADFixture(t)
	if got := f.want(http.StatusOK, "GET", "/ad/groups", "viewer", nil); len(got["ous"].([]any)) != 0 || got["plan"] != nil {
		t.Fatalf("groups = %v", got)
	}
	srv.Entries = append(srv.Entries, adtest.Unit("OU=Servers"), adtest.Unit("OU=Web,OU=Servers"))
	srv.Entries[0] = adtest.ComputerIn("OU=Web,OU=Servers", "web")
	f.want(http.StatusOK, "PUT", "/ad/connection", "boss", body)
	units := f.want(http.StatusOK, "GET", "/ad/groups", "viewer", nil)["ous"].([]any)
	if len(units) != 2 {
		t.Fatalf("units = %v", units)
	}
	top := units[0].(map[string]any)["id"].(string)
	group := func(path string) map[string]any {
		t.Helper()
		plan := f.want(http.StatusOK, "GET", path, "viewer", nil)["plan"].(map[string]any)
		return plan["groups"].([]any)[0].(map[string]any)
	}
	if g := group("/ad/groups?ou=" + top); g["name"] != "Web" || g["new_hosts"] != 1.0 || g["group_id"] != "" {
		t.Errorf("planned = %v", g)
	}
	f.want(http.StatusBadRequest, "PUT", "/ad/groups", "boss", map[string]any{"ou_id": "x"})
	f.want(http.StatusOK, "PUT", "/ad/groups", "boss", map[string]any{"ou_id": top})
	if g := group("/ad/groups"); g["group_id"] == "" || g["new_hosts"] != 0.0 {
		t.Errorf("made = %v", g)
	}
	f.want(http.StatusOK, "PUT", "/ad/groups", "boss", map[string]any{"ou_id": ""})
	if got := f.want(http.StatusOK, "GET", "/ad/groups", "viewer", nil); got["ou_id"] != nil {
		t.Errorf("still on: %v", got)
	}
}
