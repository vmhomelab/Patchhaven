package handler

import (
	"context"
	"net/http"
	"testing"
)

func TestEnroll_OnlyWithEnrolmentTokens(t *testing.T) {
	f := newEnrolFixture(t)
	for metadata, want := range map[string]int{
		`{}`:                                 http.StatusCreated,
		`{"integration_type":"proxmox-lxc"}`: http.StatusCreated,
		`{"integration_type":"direct-host"}`: http.StatusCreated,
		`{"integration_type":"api"}`:         http.StatusForbidden,
		`{"integration_type":"gethomepage"}`: http.StatusForbidden,
		`{"integration_type":"prometheus"}`:  http.StatusForbidden,
	} {
		id, key, secret := f.token(100, 0)
		if _, err := f.d.Exec(context.Background(),
			`UPDATE auto_enrollment_tokens SET metadata = $2 WHERE id = $1`, id, metadata); err != nil {
			t.Fatal(err)
		}
		if code, body := f.enrol(key, secret, map[string]interface{}{"friendly_name": "type-" + id[:8]}); code != want {
			t.Errorf("%s: got %d %v, want %d", metadata, code, body, want)
		}
	}
}
