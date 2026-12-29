package activedirectory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/activedirectory/adtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

func serverOf(s *adtest.Server) Server {
	return Server{Host: "127.0.0.1", Port: s.Port, Username: adtest.Username, Password: adtest.Password, Fingerprint: s.Fingerprint}
}

func TestRead(t *testing.T) {
	anna := "CN=Beispiel\\, Anna,CN=Users," + adtest.Domain
	s := adtest.New(
		t,
		adtest.Entry{DN: anna, Attributes: map[string]string{"displayName": "Anna Beispiel"}},
		adtest.Computer("web01", map[string]string{
			"objectGUID":  "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
			"description": "Webserver für\x00 alle", "managedBy": anna, "operatingSystemVersion": "10.0 (20348)",
			"lastLogonTimestamp": "134112672000000000", "lastLogon": "134113536000000000", "whenCreated": "20260102030405.0Z",
		}),
		adtest.Computer("old", map[string]string{"userAccountControl": "4098", "lastLogonTimestamp": "0", "managedBy": "CN=Gone,CN=Users," + adtest.Domain}),
	)
	domain, err := Read(context.Background(), serverOf(s))
	if err != nil || len(domain.Computers) != 2 {
		t.Fatalf("Read = %+v, %v", domain, err)
	}
	got := domain.Computers
	want := Computer{
		ID: "04030201-0605-0807-090a-0b0c0d0e0f10", Name: "WEB01", DNSName: "web01.ad.lab.test", OU: "Servers", Description: "Webserver für alle",
		ManagedBy: "Anna Beispiel", OS: "Windows Server 2022 Standard", OSVersion: "10.0 (20348)", Enabled: true,
		LastLogonAt: time.Unix(1766880000, 0).UTC(), CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	if got[0] != want {
		t.Errorf("web01 = %+v\nwant %+v", got[0], want)
	}
	if old := got[1]; old.Enabled || !old.LastLogonAt.IsZero() || old.ManagedBy != "Gone" {
		t.Errorf("old = %+v", old)
	}
	if s.Changes != 0 {
		t.Errorf("%d requests could have changed something", s.Changes)
	}
}

func TestReadAllPages(t *testing.T) {
	s := adtest.New(t)
	for i := range pageSize + 20 {
		s.Entries = append(s.Entries, adtest.Computer(fmt.Sprintf("host%d", i), nil))
	}
	got, err := Read(context.Background(), serverOf(s))
	if err != nil || len(got.Computers) != pageSize+20 || s.Requests != 2 {
		t.Fatalf("read %d computers in %d requests, %v", len(got.Computers), s.Requests, err)
	}
}

func TestReadProblems(t *testing.T) {
	s := adtest.New(t, adtest.Computer("web01", nil))
	for name, tc := range map[string]struct {
		change  func(*Server)
		refusal string
		want    string
	}{
		"wrong password":    {change: func(c *Server) { c.Password = "wrong" }, want: "user name or the password is wrong"},
		"no password":       {change: func(c *Server) { c.Password = "" }, want: "empty password"},
		"expired password":  {refusal: "80090308: LdapErr: DSID-0C09, comment: AcceptSecurityContext error, data 532, v4563", want: "password of the account has expired"},
		"locked":            {refusal: "AcceptSecurityContext error, data 775, v4563", want: "account is locked"},
		"base is gone":      {change: func(c *Server) { c.BaseDN = "OU=Gone," + adtest.Domain }, want: "search base does not exist"},
		"wrong certificate": {change: func(c *Server) { c.Fingerprint = strings.Repeat("ab", 32) }, want: "certificate of the server has changed"},
		"nobody listens":    {change: func(c *Server) { c.Port = 1 }, want: "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			s.Mu.Lock()
			s.Refusal = tc.refusal
			s.Mu.Unlock()
			server := serverOf(s)
			if tc.change != nil {
				tc.change(&server)
			}
			if _, err := Read(context.Background(), server); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
	s.Refusal = ""
	untrusted := serverOf(s)
	untrusted.Fingerprint = ""
	_, err := Read(context.Background(), untrusted)
	var cert *hypervisor.CertificateError
	if !errors.As(err, &cert) || cert.Fingerprint != s.Fingerprint {
		t.Errorf("error = %v", err)
	}
	s.Entries = nil
	if _, err := Read(context.Background(), serverOf(s)); !errors.Is(err, errNoComputers) {
		t.Errorf("error = %v", err)
	}
}

func ptr(s string) *string { return &s }

func TestCombine(t *testing.T) {
	computers := []db.AdComputer{
		{ID: "web", Name: "WEB01", DnsName: "web01.ad.lab.test"},
		{ID: "db", Name: "DB01", DnsName: "db01.ad.lab.test"},
		{ID: "file", Name: "FILE01"},
		{ID: "long", Name: "VERY-LONG-HOSTN", DnsName: "very-long-hostname.ad.lab.test"},
		{ID: "twin", Name: "TWIN", DnsName: "twin.ad.lab.test"},
		{ID: "hand", Name: "HAND", DnsName: "hand.ad.lab.test"},
		{ID: "mail", Name: "MAIL", DnsName: "mail.ad.lab.test"},
		{ID: "free", Name: "FREE", DnsName: "free.ad.lab.test"},
	}
	hosts := []db.ListADHostsRow{
		{ID: "h-web", FriendlyName: "Intranet", Hostname: ptr("web01")},
		{ID: "h-db", FriendlyName: "Database", Hostname: ptr("DB01.ad.lab.test.")},
		{ID: "h-file", FriendlyName: "file01"},
		{ID: "h-long", FriendlyName: "x", Hostname: ptr("very-long-hostname")},
		{ID: "h-twin1", FriendlyName: "twin1", Hostname: ptr("twin")},
		{ID: "h-twin2", FriendlyName: "twin2", Hostname: ptr("twin")},
		{ID: "h-hand", FriendlyName: "renamed", Hostname: ptr("other"), ByHand: true, ComputerID: ptr("hand")},
		{ID: "h-same", FriendlyName: "same", Hostname: ptr("hand")},
		{ID: "h-none", FriendlyName: "none", Hostname: ptr("free"), ByHand: true},
		{ID: "h-gone", FriendlyName: "gone", Hostname: ptr("free2"), ByHand: true, ComputerID: ptr("deleted")},
		{ID: "h-mail", FriendlyName: "mail", Hostname: ptr("mail.example.com")},
		{ID: "h-local", FriendlyName: "l", Hostname: ptr("localhost.localdomain")},
	}
	o := Combine(computers, hosts)
	want := map[string]string{"h-web": "web", "h-db": "db", "h-file": "file", "h-long": "long", "h-hand": "hand"}
	for _, m := range o.Matches {
		got := ""
		if m.Computer != nil {
			got = m.Computer.ID
		}
		if got != want[m.Host.ID] {
			t.Errorf("%s has computer %q, want %q", m.Host.ID, got, want[m.Host.ID])
		}
		if unclear := strings.HasPrefix(m.Host.ID, "h-twin"); unclear != (len(m.Candidates) == 1) {
			t.Errorf("%s has candidates %v", m.Host.ID, m.Candidates)
		}
	}
	if len(o.Linked) != len(want) || o.Linked["twin"] || len(o.Hosts["twin"]) != 2 || len(o.Hosts["free"]) != 0 {
		t.Errorf("linked = %v, hosts = %v", o.Linked, o.Hosts)
	}
}

func TestCombinePrefersTheFullName(t *testing.T) {
	o := Combine([]db.AdComputer{{ID: "a", Name: "WEB", DnsName: "web.ad.lab.test"}, {ID: "b", Name: "WEB-B", DnsName: "web.other.test"}},
		[]db.ListADHostsRow{{ID: "h", Hostname: ptr("web.other.test")}, {ID: "short", Hostname: ptr("web-b")}})
	if m := o.MatchOf("h"); m.Computer != nil || len(m.Candidates) != 1 || m.Candidates[0].ID != "b" {
		t.Errorf("match = %+v", m)
	}
	o = Combine(o.Computers, []db.ListADHostsRow{{ID: "h", Hostname: ptr("web")}})
	if m := o.MatchOf("h"); m.Computer != nil || len(m.Candidates) != 2 {
		t.Errorf("match = %+v", m)
	}
}

func TestRefresh(t *testing.T) {
	d := pgtest.OpenEmpty(t)
	ctx := context.Background()
	t.Setenv("AI_ENCRYPTION_KEY", strings.Repeat("ab", 32))
	enc, err := util.NewEncryption()
	if err != nil {
		t.Fatal(err)
	}
	service := New(enc)
	if err := service.Refresh(ctx, d); err != nil {
		t.Fatalf("without a connection: %v", err)
	}
	s := adtest.New(t, adtest.Computer("web01", nil), adtest.Computer("db01", nil))
	password, err := enc.Encrypt(adtest.Password)
	if err != nil {
		t.Fatal(err)
	}
	save := func() db.AdConnection {
		t.Helper()
		conn, err := d.Queries.SaveADConnection(ctx, db.SaveADConnectionParams{
			Host: "127.0.0.1", Port: int32(s.Port), CertFingerprint: s.Fingerprint, Username: adtest.Username, Password: password,
		})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	old := save()
	names := func() string {
		t.Helper()
		o, err := Load(ctx, d.Queries)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, c := range o.Computers {
			names = append(names, c.Name)
		}
		return strings.Join(names, " ")
	}
	if err := service.Refresh(ctx, d); err != nil || names() != "DB01 WEB01" {
		t.Fatalf("computers = %q, %v", names(), err)
	}

	// A failure keeps what is there and says why.
	s.Mu.Lock()
	s.Entries = nil
	s.Mu.Unlock()
	if err := service.Refresh(ctx, d); err == nil {
		t.Fatal("an empty domain was accepted")
	}
	conn, err := d.Queries.GetADConnection(ctx)
	if err != nil || conn.LastError == nil || !conn.LastSuccessAt.Valid || names() != "DB01 WEB01" {
		t.Fatalf("connection = %+v, %v, computers = %q", conn, err, names())
	}
	s.Mu.Lock()
	s.Entries = []adtest.Entry{adtest.Computer("web02", nil)}
	s.Mu.Unlock()
	if err := service.Refresh(ctx, d); err != nil || names() != "WEB02" {
		t.Fatalf("computers = %q, %v", names(), err)
	}
	if conn, _ = d.Queries.GetADConnection(ctx); conn.LastError != nil {
		t.Errorf("the error is still there: %s", *conn.LastError)
	}

	// What was read with an older connection is dropped.
	time.Sleep(5 * time.Millisecond)
	save()
	if err := Store(ctx, d, old.UpdatedAt, &Domain{Computers: []Computer{{ID: "x", Name: "X"}}}); err != nil || names() != "WEB02" {
		t.Fatalf("computers = %q, %v", names(), err)
	}
}
