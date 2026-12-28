package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/homeassistant"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

type wakeCounter int

func (c *wakeCounter) Wake() { *c++ }

func TestHomeAssistantAPI(t *testing.T) {
	t.Setenv("AI_ENCRYPTION_KEY", "test")
	d := pgtest.OpenEmpty(t)
	perms := store.NewPermissionsStore(d)
	for _, p := range []models.RolePermission{
		{Role: "settings", CanManageSettings: true},
		{Role: "admin", CanManageSettings: true, CanManagePatching: true},
	} {
		if err := perms.UpsertRole(context.Background(), &p); err != nil {
			t.Fatal(err)
		}
	}
	enc, err := util.NewEncryption()
	if err != nil {
		t.Fatal(err)
	}
	var wakes wakeCounter
	var checked []homeassistant.Broker
	var checkErr error
	h := NewHomeAssistantHandler(d, perms, store.NewAuditLogsStore(d), enc, &wakes, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.check = func(_ context.Context, b homeassistant.Broker) error {
		checked = append(checked, b)
		return checkErr
	}
	put := func(role string, change map[string]any) (int, map[string]any) {
		t.Helper()
		body := map[string]any{"enabled": true, "host": "ha.lan", "port": 1883, "username": "patchhaven", "discovery_prefix": "homeassistant"}
		maps.Copy(body, change)
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(b))
		w := httptest.NewRecorder()
		h.Update(w, r.WithContext(context.WithValue(r.Context(), middleware.UserRoleKey, role)))
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return w.Code, out
	}

	for name, change := range map[string]map[string]any{
		"no host":       {"host": " "},
		"host with URL": {"host": "mqtt://ha.lan"},
		"no port":       {"port": 0},
		"wildcard":      {"discovery_prefix": "home/#"},
		"metadata":      {"host": "169.254.169.254"},
		"snapshot":      {"snapshot_keep_days": 99},
		"fingerprint":   {"use_tls": true, "cert_fingerprint": "xyz"},
	} {
		if code, _ := put("admin", change); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _ := put("settings", map[string]any{"allow_install": true}); code != http.StatusForbidden {
		t.Errorf("allow_install without permission: %d", code)
	}
	if len(checked) != 0 || wakes != 0 {
		t.Fatalf("checked = %v, wakes = %d", checked, wakes)
	}

	checkErr = errors.New("not authorized")
	if code, _ := put("admin", map[string]any{"password": "wrong"}); code != http.StatusBadGateway {
		t.Errorf("broken connection: %d", code)
	}
	checkErr = &hypervisor.CertificateError{Fingerprint: "ab"}
	if code, out := put("admin", map[string]any{"password": "x", "use_tls": true}); code != http.StatusConflict || out["certificate"].(map[string]any)["fingerprint"] != "ab" {
		t.Errorf("certificate: %d %v", code, out)
	}
	checkErr = nil

	code, out := put("admin", map[string]any{"password": "secret", "allow_install": true})
	if code != http.StatusOK || out["password_set"] != true || out["password"] != nil || out["allow_install"] != true || wakes != 1 {
		t.Fatalf("save: %d %v, wakes = %d", code, out, wakes)
	}
	// Without the permission, not even the broker may change while it can start updates.
	if code, _ := put("settings", map[string]any{"host": "evil.lan", "password": "x", "allow_install": true}); code != http.StatusForbidden {
		t.Errorf("change of the broker: %d", code)
	}
	if code, _ := put("admin", nil); code != http.StatusOK || checked[len(checked)-1].Password != "secret" {
		t.Errorf("the saved password was not used: %d %+v", code, checked)
	}
	for name, change := range map[string]map[string]any{"host": {"host": "evil.lan"}, "port": {"port": 1884}, "user": {"username": "other"}} {
		if code, out := put("admin", change); code != http.StatusBadRequest || out["error"] != enterBrokerPasswordAgain {
			t.Errorf("other %s with the saved password: %d %v", name, code, out)
		}
	}
	n := len(checked)
	if code, out := put("admin", map[string]any{"enabled": false}); code != http.StatusOK || out["enabled"] != false || len(checked) != n {
		t.Errorf("switch off: %d %v", code, out)
	}
	if code, out := put("admin", map[string]any{"username": ""}); code != http.StatusOK || out["password_set"] != false {
		t.Errorf("without an account: %d %v", code, out)
	}
}
