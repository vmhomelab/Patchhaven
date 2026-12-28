package handler

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtg/prtgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtgpause"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

func newPRTGFixture(t *testing.T) (*patchScriptFixture, *prtgtest.Server, map[string]any) {
	t.Setenv("SESSION_SECRET", "test")
	f := newPatchScriptFixture(t)
	perms := store.NewPermissionsStore(f.d)
	if err := perms.UpsertRole(context.Background(), &models.RolePermission{Role: "boss", CanViewHosts: true, CanManageSettings: true}); err != nil {
		t.Fatal(err)
	}
	enc, err := util.NewEncryption()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := NewPRTGHandler(f.d, perms, store.NewAuditLogsStore(f.d), enc, prtgpause.New(enc, &fakeAgents{}, log), log)
	f.router.Get("/servers", h.ListServers)
	f.router.Post("/servers", h.CreateServer)
	f.router.Put("/servers/{id}", h.UpdateServer)
	f.router.Delete("/servers/{id}", h.DeleteServer)
	f.router.Get("/devices", h.ListDevices)
	f.router.Get("/hosts", h.ListHosts)
	f.router.Put("/hosts/{hostId}", h.SetHost)
	f.router.Get("/pauses", h.ListPauses)
	srv := prtgtest.New(t, map[int64]*prtgtest.Device{2001: {Name: "web", Host: "10.0.0.5"}})
	return f, srv, map[string]any{"name": "Monitoring", "url": srv.URL, "api_key": prtgtest.APIKey, "cert_fingerprint": srv.Fingerprint()}
}

func TestPRTGConnection(t *testing.T) {
	f, srv, body := newPRTGFixture(t)
	body["cert_fingerprint"] = ""
	cert, _ := f.want(http.StatusConflict, "POST", "/servers", "boss", body)["certificate"].(map[string]any)
	if cert["fingerprint"] != srv.Fingerprint() {
		t.Fatalf("certificate = %v", cert)
	}
	body["cert_fingerprint"] = cert["fingerprint"]
	for field, value := range map[string]any{"name": "", "url": "http://prtg", "api_key": "", "cert_fingerprint": "x", "max_pause_minutes": 5} {
		wrong := map[string]any{}
		for k, v := range body {
			wrong[k] = v
		}
		wrong[field] = value
		f.want(http.StatusBadRequest, "POST", "/servers", "boss", wrong)
	}
	body["api_key"] = "wrong"
	f.want(http.StatusBadGateway, "POST", "/servers", "boss", body)
	body["api_key"] = prtgtest.APIKey
	created := f.want(http.StatusCreated, "POST", "/servers", "boss", body)
	if created["max_pause_minutes"] != 240.0 || created["api_key"] != nil {
		t.Errorf("created = %v", created)
	}
	path := "/servers/" + created["id"].(string)

	var stored string
	if err := f.d.RawQueryRow(context.Background(), `SELECT api_key FROM prtg_servers`).Scan(&stored); err != nil || strings.Contains(stored, prtgtest.APIKey) {
		t.Errorf("stored key = %q, %v", stored, err)
	}
	// Without the key the name can change, but not where the saved one is sent.
	body["api_key"], body["name"], body["max_pause_minutes"] = "", "PRTG", 120
	if out := f.want(http.StatusOK, "PUT", path, "boss", body); out["name"] != "PRTG" || out["max_pause_minutes"] != 120.0 {
		t.Errorf("updated = %v", out)
	}
	body["url"] = "https://127.0.0.1:1"
	f.want(http.StatusBadRequest, "PUT", path, "boss", body)

	one := func(as string) map[string]any {
		return f.want(http.StatusOK, "GET", "/servers", as, nil)["servers"].([]any)[0].(map[string]any)
	}
	if one("boss")["url"] != srv.URL || one("patcher")["url"] != nil || one("patcher")["name"] != "PRTG" {
		t.Errorf("list = %v, %v", one("boss"), one("patcher"))
	}
	f.want(http.StatusNoContent, "DELETE", path, "boss", nil)
	f.want(http.StatusNotFound, "DELETE", path, "boss", nil)
}

func TestPRTGDevicesOfAHost(t *testing.T) {
	f, _, body := newPRTGFixture(t)
	server := f.want(http.StatusCreated, "POST", "/servers", "boss", body)["id"]
	host := f.host("ubuntu")
	get := func() (string, []any) {
		h := f.want(http.StatusOK, "GET", "/hosts?refresh=true", "patcher", nil)["hosts"].([]any)[0].(map[string]any)
		return h["mode"].(string), h["devices"].([]any)
	}
	if mode, devices := get(); mode != "auto" || len(devices) != 0 {
		t.Errorf("before: %s, %v", mode, devices)
	}
	f.exec(`UPDATE hosts SET ip = '10.0.0.5' WHERE id = $1`, host)
	if mode, devices := get(); mode != "auto" || len(devices) != 1 {
		t.Errorf("by address: %s, %v", mode, devices)
	}
	f.exec(`UPDATE hosts SET ip = NULL WHERE id = $1`, host)
	if list := f.want(http.StatusOK, "GET", "/devices", "boss", nil)["devices"].([]any); len(list) != 1 {
		t.Errorf("devices = %v", list)
	}
	choose := func(id int) map[string]any {
		return map[string]any{"mode": "devices", "devices": []map[string]any{{"server_id": server, "id": id}}}
	}
	f.want(http.StatusBadGateway, "PUT", "/hosts/"+host, "boss", choose(9))
	f.want(http.StatusNotFound, "PUT", "/hosts/unknown", "boss", choose(2001))
	f.want(http.StatusBadRequest, "PUT", "/hosts/"+host, "boss", map[string]any{"mode": "devices"})
	f.want(http.StatusBadRequest, "PUT", "/hosts/"+host, "boss", map[string]any{"mode": "x"})
	f.want(http.StatusOK, "PUT", "/hosts/"+host, "boss", choose(2001))
	if mode, devices := get(); mode != "devices" || devices[0].(map[string]any)["name"] != "web" {
		t.Errorf("by hand: %s, %v", mode, devices)
	}
	f.want(http.StatusOK, "PUT", "/hosts/"+host, "boss", map[string]any{"mode": "never"})
	if mode, devices := get(); mode != "never" || len(devices) != 0 {
		t.Errorf("never: %s, %v", mode, devices)
	}
	f.want(http.StatusOK, "PUT", "/hosts/"+host, "boss", map[string]any{"mode": "auto"})
	if mode, _ := get(); mode != "auto" {
		t.Errorf("reset: %s", mode)
	}
}

func TestPRTGPausesAreListedWithTheirRun(t *testing.T) {
	f, _, body := newPRTGFixture(t)
	server := f.want(http.StatusCreated, "POST", "/servers", "boss", body)["id"]
	host := f.host("ubuntu")
	run := f.want(http.StatusOK, "POST", "/trigger", "patcher", map[string]any{"host_id": host, "patch_type": "patch_all", "pending_approval": true})["patch_run_id"].(string)
	f.exec(`INSERT INTO prtg_pauses (id, server_id, device_id, device_name, host_id, host_name, patch_run_id, status) VALUES ('p', $1, 2001, 'web', $2, 'host', $3, 'active')`, server, host, run)
	list := f.want(http.StatusOK, "GET", "/runs/"+run, "patcher", nil)["prtg_pauses"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["device_name"] != "web" {
		t.Errorf("run = %v", list)
	}
	list = f.want(http.StatusOK, "GET", "/pauses", "patcher", nil)["pauses"].([]any)
	if p := list[0].(map[string]any); p["server_name"] != "Monitoring" || p["restart"] != false {
		t.Errorf("pauses = %v", p)
	}
}
