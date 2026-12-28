package hypervisor

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor/contabotest"
)

func contaboConfig(srv *contabotest.Server) Config {
	return Config{
		Kind: KindContabo, URL: srv.URL, ClientID: contabotest.ClientID, ClientSecret: contabotest.ClientSecret,
		Username: contabotest.Username, Secret: contabotest.Password, Fingerprint: srv.Fingerprint(),
	}
}

func TestContabo(t *testing.T) {
	contaboRetryWait = time.Millisecond
	srv := contabotest.New(t,
		&contabotest.Instance{ID: 100, DisplayName: "web", MAC: "00:50:56:00:00:01"},
		&contabotest.Instance{ID: 101, MAC: "00:50:56:00:00:02"},
		&contabotest.Instance{ID: 102, DisplayName: "new"},
	)
	srv.PageSize, srv.Busy = 2, 2
	c, err := Connect(t.Context(), contaboConfig(srv))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	vms, err := c.ListVMs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(vms) != 3 || vms[0].Ref != "100" || vms[0].Name != "web" || !slices.Equal(vms[0].MACs, []string{"00:50:56:00:00:01"}) || vms[1].Name != "vmi101" || vms[2].MACs != nil {
		t.Fatalf("vms = %+v", vms)
	}
	createAndDelete(t, c, "100")
	if list, err := c.ListSnapshots(t.Context(), "100"); err != nil || !list[0].ExpiresAt.Equal(contabotest.Taken.AddDate(0, 0, 30)) {
		t.Errorf("snapshots = %+v, %v", list, err)
	}
	if srv.SignIns != 1 {
		t.Errorf("signed in %d times", srv.SignIns)
	}
	for _, ref := range []string{"555", "..", "100/snapshots", ""} {
		if _, err := c.VM(t.Context(), ref); !errors.Is(err, ErrVMNotFound) {
			t.Errorf("VM(%q): %v", ref, err)
		}
	}
	if _, err := c.HasSnapshot(t.Context(), "555", "x"); !errors.Is(err, ErrVMNotFound) {
		t.Errorf("snapshot of a missing VM: %v", err)
	}
}

func TestContaboWaitsUntilTheSnapshotIsListed(t *testing.T) {
	srv := contabotest.New(t, &contabotest.Instance{ID: 100})
	c, _ := Connect(t.Context(), contaboConfig(srv))
	defer c.Close()
	done := func(task string, want bool) {
		t.Helper()
		if got, taskErr, err := c.TaskDone(t.Context(), task); got != want || taskErr != nil || err != nil {
			t.Fatalf("TaskDone = %v, %v, %v", got, taskErr, err)
		}
	}
	for _, start := range []func() (string, error){
		func() (string, error) { return c.StartSnapshot(t.Context(), "100", "a", "") },
		func() (string, error) { return c.StartDelete(t.Context(), "100", "a") },
	} {
		srv.Hold = true
		task, err := start()
		if err != nil {
			t.Fatal(err)
		}
		done(task, false)
		srv.Hold = false
		done(task, true)
	}
}

func TestContaboRollback(t *testing.T) {
	contaboRollbackTime = 0
	defer func() { contaboRollbackTime = time.Minute }()
	srv := contabotest.New(t, &contabotest.Instance{ID: 100})
	c, _ := Connect(t.Context(), contaboConfig(srv))
	defer c.Close()
	rollBack(t, c, "100")
	if i := srv.Instances[0]; i.RolledBackTo != i.Snapshots[0].ID || i.Off {
		t.Errorf("instance = %+v", i)
	}
	if _, err := c.StartRollback(t.Context(), "100", "gone", true); !errors.Is(err, ErrSnapshotNotFound) {
		t.Errorf("missing snapshot: %v", err)
	}
	contaboRollbackTime = time.Minute
	task, err := c.StartRollback(t.Context(), "100", srv.Instances[0].Snapshots[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if done, _, err := c.TaskDone(t.Context(), task); done || err != nil {
		t.Errorf("done at once: %v, %v", done, err)
	}
}

func TestContaboRefuses(t *testing.T) {
	srv := contabotest.New(t, &contabotest.Instance{ID: 100})
	srv.Limit = 0
	c, _ := Connect(t.Context(), contaboConfig(srv))
	defer c.Close()
	if _, err := c.StartSnapshot(t.Context(), "100", "a", ""); err == nil || !strings.Contains(err.Error(), "Too many snapshots") || !strings.Contains(err.Error(), "plan") {
		t.Errorf("no room: %v", err)
	}
	cfg := contaboConfig(srv)
	cfg.Secret = "wrong"
	c, _ = Connect(t.Context(), cfg)
	if _, err := c.ListVMs(t.Context()); err == nil || !strings.Contains(err.Error(), "refused to sign in") {
		t.Errorf("wrong password: %v", err)
	}
	cfg.Fingerprint = ""
	c, _ = Connect(t.Context(), cfg)
	var cert *CertificateError
	if _, err := c.ListVMs(t.Context()); !errors.As(err, &cert) {
		t.Errorf("untrusted certificate: %v", err)
	}
}

func TestContaboSnapshotThatTimesOutIsLookedFor(t *testing.T) {
	srv := contabotest.New(t, &contabotest.Instance{ID: 100})
	client, _ := Connect(t.Context(), contaboConfig(srv))
	defer client.Close()
	c := client.(*contabo)
	if err := c.signIn(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.http.Timeout = 50 * time.Millisecond
	srv.Mu.Lock()
	task, err := c.StartSnapshot(t.Context(), "100", "a", "")
	srv.Mu.Unlock()
	if err != nil || task == "" {
		t.Fatalf("StartSnapshot = %q, %v", task, err)
	}
	c.http.Timeout = requestTimeout
	waitForTask(t, c, task)
}

func TestContaboSignInHost(t *testing.T) {
	cfg := Config{Kind: KindContabo, URL: ContaboURL}
	client, err := Connect(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := client.(*contabo).tokenURL; got != "https://auth.contabo.com/auth/realms/contabo/protocol/openid-connect/token" {
		t.Errorf("tokenURL = %s", got)
	}
}
