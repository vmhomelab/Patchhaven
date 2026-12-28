package homeassistant

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/alicebob/miniredis/v2"
	"github.com/hibiken/asynq"
	broker "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"
	"github.com/redis/go-redis/v9"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

type fakeAgents struct{}

func (fakeAgents) IsConnected(apiID string) bool { return apiID == "web" }

type fakeQueue struct{ started chan queue.RunPatchPayload }

func (f fakeQueue) Enqueue(task *asynq.Task, _ ...asynq.Option) (*asynq.TaskInfo, error) {
	var p queue.RunPatchPayload
	err := json.Unmarshal(task.Payload(), &p)
	f.started <- p
	return nil, err
}

type fixture struct {
	t      *testing.T
	d      *database.DB
	broker *broker.Server
	port   int
	queue  fakeQueue
	s      *Service
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, d: pgtest.OpenEmpty(t), queue: fakeQueue{started: make(chan queue.RunPatchPayload, 10)}}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.port = l.Addr().(*net.TCPAddr).Port
	f.broker = broker.New(&broker.Options{InlineClient: true, Logger: discard})
	if err := f.broker.AddHook(new(auth.Hook), &auth.Options{Ledger: &auth.Ledger{Auth: auth.AuthRules{{Username: "patchhaven", Password: "secret", Allow: true}}}}); err != nil {
		t.Fatal(err)
	}
	if err := f.broker.AddListener(listeners.NewNet("test", l)); err != nil {
		t.Fatal(err)
	}
	go func() { _ = f.broker.Serve() }()
	t.Cleanup(func() { _ = f.broker.Close() })
	f.exec(`INSERT INTO settings (id, updated_at) SELECT 'test', NOW() WHERE NOT EXISTS (SELECT 1 FROM settings)`)
	f.exec(`UPDATE settings SET server_url = 'https://patch.lan/'`)
	f.exec(`UPDATE home_assistant_settings SET instance_id = 'abcd1234', host = '127.0.0.1', port = $1`, f.port)
	f.s = New(f.d, nil, fakeAgents{}, f.queue, nil, func(*string) string { return "Europe/Berlin" }, "a", "2.3.0", discard)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.d.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) host(id, osType, agentVersion string) {
	f.exec(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, agent_version) VALUES ($1, 'Host ' || $1, $2, '1', NOW(), $1, 'key-' || $1, $3)`, id, osType, agentVersion)
}

func (f *fixture) update(host, name, version string, security bool) {
	id := host + name
	f.exec(`INSERT INTO packages (id, name, updated_at) VALUES ($1, $2, NOW())`, id, name)
	f.exec(`INSERT INTO host_packages (id, host_id, package_id, current_version, available_version, needs_update, is_security_update) VALUES ($1, $2, $1, '1', $3, true, $4)`, id, host, version, security)
}

func (f *fixture) step() error {
	f.s.lastAttempt = time.Time{}
	return f.s.step(f.t.Context())
}

func (f *fixture) mustStep() {
	f.t.Helper()
	if err := f.step(); err != nil {
		f.t.Fatal(err)
	}
}

// retained returns the retained messages of the broker by topic.
func (f *fixture) retained() map[string]string {
	out := map[string]string{}
	for topic, p := range f.broker.Topics.Retained.GetAll() {
		if !strings.HasPrefix(topic, "$SYS") {
			out[topic] = string(p.Payload)
		}
	}
	return out
}

func (f *fixture) json(topic string) map[string]any {
	f.t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(f.retained()[topic]), &out); err != nil {
		f.t.Fatalf("%s: %q: %v", topic, f.retained()[topic], err)
	}
	return out
}

func (f *fixture) connected() (bool, string) {
	f.t.Helper()
	s, err := f.d.Queries.GetHomeAssistantSettings(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	if s.LastError == nil {
		return s.Connected, ""
	}
	return s.Connected, *s.LastError
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 100 {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("never happened: %s", what)
}

func (f *fixture) signIn() {
	f.t.Helper()
	// The broker of the fixture wants a password, and without a key none can be saved.
	if err := f.broker.AddHook(new(auth.AllowHook), nil); err != nil {
		f.t.Fatal(err)
	}
}

const base = "patchhaven/abcd1234"

func TestPublish(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	f.host("web", "Ubuntu", "2.2.0")
	f.host("new", "Debian", "2.2.0")
	f.exec(`UPDATE hosts SET status = 'pending' WHERE id = 'new'`)
	f.update("web", "curl", "8.1", false)
	f.update("web", "openssl", "3.1", true)
	f.update("web", "linux-image", "6.2", true)
	f.exec(`INSERT INTO package_exclusions (id, name, patterns, all_hosts, host_ids, host_group_ids) VALUES ('x', 'Kernel', '{linux-*}', true, '{}', '{}')`)

	f.mustStep()
	if got := f.retained(); len(got) != 0 {
		t.Fatalf("published while switched off: %v", got)
	}

	f.exec(`UPDATE home_assistant_settings SET enabled = true`)
	f.mustStep()
	if ok, msg := f.connected(); !ok || msg != "" {
		t.Fatalf("status = %v %q", ok, msg)
	}
	if got := f.retained()[base+"/status"]; got != "online" {
		t.Errorf("status = %q", got)
	}
	state := f.json(base + "/host/web/state")
	if state["updates"] != 2.0 || state["security_updates"] != 1.0 || state["restart"] != "OFF" || state["agent"] != "ON" {
		t.Errorf("state = %v", state)
	}
	update := f.json(base + "/host/web/update")
	first := update["latest_version"]
	if !strings.HasPrefix(first.(string), "2 updates (") || update["installed_version"] != updatesPending || update["release_summary"] != "1 security update. openssl, curl" ||
		update["release_url"] != "https://patch.lan/hosts/web" || update["in_progress"] != false {
		t.Errorf("update = %v", update)
	}
	config := f.json("homeassistant/device/patchhaven_web/config")
	component := config["components"].(map[string]any)["update"].(map[string]any)
	if _, ok := component["command_topic"]; ok || config["availability_topic"] != base+"/status" {
		t.Errorf("config = %v", config)
	}
	if _, ok := f.retained()[base+"/host/new/state"]; ok {
		t.Error("published a host that never reported")
	}

	// Another version of a package is another set of updates, even if their number is the same.
	f.exec(`UPDATE host_packages SET available_version = '3.2' WHERE id = 'webopenssl'`)
	f.exec(`UPDATE home_assistant_settings SET allow_install = true`)
	f.mustStep()
	if got := f.json(base + "/host/web/update")["latest_version"]; got == first {
		t.Errorf("latest_version stayed %v", got)
	}
	component = f.json("homeassistant/device/patchhaven_web/config")["components"].(map[string]any)["update"].(map[string]any)
	if component["command_topic"] != base+"/host/web/install" || component["payload_install"] != "install" {
		t.Errorf("update component = %v", component)
	}

	f.exec(`UPDATE host_packages SET needs_update = false`)
	f.mustStep()
	if update = f.json(base + "/host/web/update"); update["latest_version"] != upToDate || update["installed_version"] != upToDate {
		t.Errorf("update = %v", update)
	}
}

func TestRemovedHosts(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	f.host("web", "Ubuntu", "2.2.0")
	f.host("db", "Ubuntu", "2.2.0")
	f.exec(`UPDATE home_assistant_settings SET enabled = true`)
	f.mustStep()
	// The host is deleted while the server is off, so only the broker still knows it.
	f.s.disconnect(t.Context(), true)
	f.exec(`DELETE FROM hosts WHERE id = 'db'`)
	eventually(t, "the deleted host is removed", func() bool {
		f.mustStep()
		_, ok := f.retained()["homeassistant/device/patchhaven_db/config"]
		return !ok
	})
	// A second Patchhaven on the same broker keeps its hosts.
	if err := f.broker.Publish("patchhaven/other/host/x/state", []byte("{}"), true, 1); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE home_assistant_settings SET enabled = false`)
	f.mustStep()
	got := f.retained()
	if len(got) != 2 || got[base+"/status"] != "offline" || got["patchhaven/other/host/x/state"] != "{}" {
		t.Errorf("left on the broker: %v", got)
	}
	if ok, _ := f.connected(); ok {
		t.Error("still connected")
	}
}

func TestInstall(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	f.host("web", "Ubuntu", "2.2.0")
	f.host("old", "Windows Server 2022", "1.0.0")
	f.host("late", "Ubuntu", "2.2.0")
	f.exec(`INSERT INTO patch_policies (id, name, patch_delay_type, delay_minutes, updated_at) VALUES ('p', 'Later', 'delayed', 60, NOW())`)
	f.exec(`INSERT INTO patch_policy_assignments (id, patch_policy_id, target_type, target_id) VALUES ('a', 'p', 'host', 'late')`)
	f.exec(`UPDATE home_assistant_settings SET enabled = true, allow_install = true, snapshot_keep_days = 3`)
	// Left over on the broker, for example by a wrong automation.
	if err := f.broker.Publish(base+"/host/web/install", []byte("install"), true, 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { f.s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	eventually(t, "connected", func() bool { ok, _ := f.connected(); return ok })
	command := func(host, payload string) {
		t.Helper()
		if err := f.broker.Publish(base+"/host/"+host+"/install", []byte(payload), false, 1); err != nil {
			t.Fatal(err)
		}
	}
	command("web", "something else")
	command("unknown", "install")
	command("old", "install")
	select {
	case p := <-f.queue.started:
		t.Fatalf("started %+v", p)
	case <-time.After(300 * time.Millisecond):
	}

	command("web", "install")
	command("web", "install")
	p := <-f.queue.started
	if p.HostID != "web" || p.ApiID != "web" || p.PatchType != "patch_all" {
		t.Errorf("payload = %+v", p)
	}
	eventually(t, "in progress", func() bool { return f.json(base + "/host/web/update")["in_progress"] == true })
	var status, source string
	var keep int32
	var window bool
	row := f.d.RawQueryRow(context.Background(), `SELECT status, policy_snapshot->>'source', snapshot_keep_days, start_before IS NOT NULL FROM patch_runs WHERE id = $1`, p.PatchRunID)
	if err := row.Scan(&status, &source, &keep, &window); err != nil || status != "queued" || source != Source || keep != 3 || !window {
		t.Errorf("run = %s %s %d %v, %v", status, source, keep, window, err)
	}

	command("late", "install")
	command("late", "install")
	if p = <-f.queue.started; p.HostID != "late" {
		t.Errorf("payload = %+v", p)
	}
	command("web", "install")
	time.Sleep(300 * time.Millisecond)
	var runs, scheduled int
	if err := f.d.RawQueryRow(context.Background(), `SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'scheduled') FROM patch_runs`).Scan(&runs, &scheduled); err != nil || runs != 2 || scheduled != 1 || len(f.queue.started) != 0 {
		t.Errorf("runs = %d, scheduled = %d, %v", runs, scheduled, err)
	}

	// A command may still arrive after installing was switched off.
	f.exec(`UPDATE patch_runs SET status = 'completed', completed_at = NOW()`)
	f.exec(`UPDATE home_assistant_settings SET allow_install = false`)
	command("web", "install")
	time.Sleep(200 * time.Millisecond)
	if len(f.queue.started) != 0 {
		t.Error("installed although it is switched off")
	}
}

func TestWrongPassword(t *testing.T) {
	f := newFixture(t)
	b := Broker{Host: "127.0.0.1", Port: f.port, Username: "patchhaven", Password: "secret"}
	if err := Check(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	b.Password = "wrong"
	if err := Check(t.Context(), b); err == nil {
		t.Fatal("signed in with a wrong password")
	}
	f.exec(`UPDATE home_assistant_settings SET enabled = true`)
	if err := f.step(); err == nil {
		t.Fatal("connected without a password")
	}
	if ok, msg := f.connected(); ok || msg == "" {
		t.Errorf("status = %v %q", ok, msg)
	}
}

func TestReconnect(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	f.host("web", "Ubuntu", "2.2.0")
	f.exec(`UPDATE home_assistant_settings SET enabled = true`)
	f.mustStep()
	client, ok := f.broker.Clients.Get("patchhaven-abcd1234")
	if !ok {
		t.Fatal("not signed in")
	}
	_ = f.broker.DisconnectClient(client, packets.ErrServerShuttingDown)
	client.Stop(nil)
	eventually(t, "loss noticed", func() bool { return !f.s.conn.client.IsConnectionOpen() })
	// Not at once again, else two servers could throw each other out all the time.
	f.s.lastAttempt = time.Now()
	if err := f.s.step(t.Context()); err != nil || f.s.conn != nil {
		t.Fatalf("connection = %v, %v", f.s.conn, err)
	}
	f.mustStep()
	if f.s.conn == nil || f.retained()[base+"/status"] != "online" {
		t.Error("not connected again")
	}
}

func TestLeader(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	a, b := &Service{rdb: rdb, serverID: "a"}, &Service{rdb: rdb, serverID: "b"}
	for _, c := range []struct {
		s    *Service
		want bool
	}{{a, true}, {b, false}, {a, true}} {
		if got, err := c.s.lead(t.Context()); err != nil || got != c.want {
			t.Fatalf("%s leads = %v, %v", c.s.serverID, got, err)
		}
	}
	b.resign(t.Context())
	a.resign(t.Context())
	if got, err := b.lead(t.Context()); err != nil || !got {
		t.Fatalf("b did not take over: %v, %v", got, err)
	}
}

func TestSummary(t *testing.T) {
	var updates []db.ListHomeAssistantUpdatesRow
	for i := range 80 {
		updates = append(updates, db.ListHomeAssistantUpdatesRow{Name: fmt.Sprintf("bibliothek-ü%02d", i), IsSecurityUpdate: i == 79})
	}
	got := summary(updates, 1)
	if !strings.HasPrefix(got, "1 security update. bibliothek-ü79, bibliothek-ü00, ") || !strings.HasSuffix(got, " more") || utf8.RuneCountInString(got) > maxSummary {
		t.Errorf("summary = %q", got)
	}
	if got := summary([]db.ListHomeAssistantUpdatesRow{{Name: strings.Repeat("x", 300)}}, 0); got != "" {
		t.Errorf("summary = %q", got)
	}
}

func TestWebURL(t *testing.T) {
	for raw, want := range map[string]string{"https://a.lan/": "https://a.lan", "http://a.lan:3000": "http://a.lan:3000", "": "", "a.lan": "", "ftp://a": "", "https://": ""} {
		if got := webURL(raw); got != want {
			t.Errorf("webURL(%q) = %q", raw, got)
		}
	}
}

func TestTopics(t *testing.T) {
	top := newTopics("abcd1234", "homeassistant")
	var got []string
	for _, topic := range []string{base + "/host/x/state", base + "/host/x/update", base + "/host//state", base + "/host/x/y/state", "patchhaven/other/host/x/state"} {
		if id, ok := top.hostID(topic, "state"); ok {
			got = append(got, id)
		}
	}
	if !slices.Equal(got, []string{"x"}) {
		t.Errorf("hosts = %v", got)
	}
}
