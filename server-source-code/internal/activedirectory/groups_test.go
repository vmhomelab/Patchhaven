package activedirectory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/activedirectory/adtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

func TestReadUnits(t *testing.T) {
	inContainer := adtest.Computer("deep", nil)
	inContainer.DN = "CN=deep,CN=Box,OU=Web,OU=Servers," + adtest.Domain
	noUnit := adtest.Computer("new", nil)
	noUnit.DN = "CN=new,CN=Computers," + adtest.Domain
	s := adtest.New(t, adtest.Unit("OU=Servers"), adtest.Unit("OU=Web,OU=Servers"), adtest.ComputerIn("ou=web,OU=Servers", "web01"), inContainer, noUnit)
	got, err := Read(context.Background(), serverOf(s))
	if err != nil || len(got.Units) != 2 || !slices.Equal(got.Units[1].Path, []string{"Servers", "Web"}) {
		t.Fatalf("Read = %+v, %v", got, err)
	}
	web := got.Units[1].ID
	if c := got.Computers; c[0].UnitID != web || c[1].UnitID != web || c[2].UnitID != "" {
		t.Errorf("computers = %+v", c)
	}
}

func TestGroups(t *testing.T) {
	d := pgtest.OpenEmpty(t)
	ctx := context.Background()
	q := d.Queries
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	addHost := func(name string) {
		t.Helper()
		exec(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key) VALUES ($1, $1, $1, 'windows', '1', NOW(), $1, $1)`, name)
	}
	for _, name := range []string{"web1", "web2", "prod", "db", "top", "pc"} {
		addHost(name)
	}
	// Made by hand before, with a host of its own.
	exec(`INSERT INTO host_groups (id, name, updated_at) VALUES ('mine', 'web', NOW())`)
	exec(`INSERT INTO host_group_memberships (id, host_id, host_group_id) VALUES ('m1', 'web1', 'mine'), ('m2', 'pc', 'mine')`)

	conn, err := q.SaveADConnection(ctx, db.SaveADConnectionParams{Host: "dc", Port: 636, Username: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	domain := &Domain{
		Units: []Unit{
			{ID: "servers", Path: []string{"Servers"}}, {ID: "web", Path: []string{"Servers", "Web"}}, {ID: "webprod", Path: []string{"Servers", "Web", "Prod"}},
			{ID: "sql", Path: []string{"Servers", "SQL"}}, {ID: "empty", Path: []string{"Servers", "Empty"}}, {ID: "clients", Path: []string{"Clients"}},
		},
		Computers: []Computer{
			{ID: "1", Name: "WEB1", UnitID: "web"}, {ID: "2", Name: "WEB2", UnitID: "web"}, {ID: "3", Name: "PROD", UnitID: "webprod"},
			{ID: "4", Name: "DB", UnitID: "sql"}, {ID: "5", Name: "TOP", UnitID: "servers"}, {ID: "6", Name: "PC", UnitID: "clients"},
		},
	}
	read := func() {
		t.Helper()
		if err := Store(ctx, d, conn.UpdatedAt, domain); err != nil {
			t.Fatal(err)
		}
	}
	// groups lists every group with its hosts.
	groups := func() string {
		t.Helper()
		all, err := q.ListHostGroups(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, g := range all {
			ids, err := q.GetHostIDsByGroup(ctx, g.ID)
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(ids)
			out = append(out, g.Name+":"+strings.Join(ids, ","))
		}
		slices.Sort(out)
		return strings.Join(out, " | ")
	}
	want := func(what, want string) {
		t.Helper()
		if got := groups(); got != want {
			t.Errorf("%s: %s\nwant %s", what, got, want)
		}
	}
	idOf := func(name string) string {
		t.Helper()
		all, _ := q.ListHostGroups(ctx)
		for _, g := range all {
			if g.Name == name {
				return g.ID
			}
		}
		t.Fatalf("no group %s", name)
		return ""
	}

	read()
	want("nothing chosen", "web:pc,web1")
	plan, err := PlanGroups(ctx, q, "servers", false)
	if err != nil || len(plan.Units) != 4 || len(plan.Outside) != 1 {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	want("only planned", "web:pc,web1")

	servers, gone := "servers", "gone"
	if err := ChooseUnit(ctx, d, &gone); !errors.Is(err, ErrNoUnit) {
		t.Fatalf("error = %v", err)
	}
	if err := ChooseUnit(ctx, d, &servers); err != nil {
		t.Fatal(err)
	}
	want("chosen", "SQL:db | Web (AD):web1,web2 | Web / Prod:prod | web:pc,web1")
	read()
	want("read again", "SQL:db | Web (AD):web1,web2 | Web / Prod:prod | web:pc,web1")

	// What the user changes stays: a host taken out, a new name, a deleted group.
	exec(`DELETE FROM host_group_memberships WHERE host_id = 'web2'`)
	exec(`UPDATE host_groups SET name = 'Webserver' WHERE name = 'Web (AD)'`)
	exec(`DELETE FROM host_groups WHERE name = 'SQL'`)
	addHost("web3")
	domain.Computers = append(domain.Computers, Computer{ID: "7", Name: "WEB3", UnitID: "web"})
	domain.Units[1].Path[1] = "Renamed"
	read()
	want("changed by hand", "Web / Prod:prod | Webserver:web1,web3 | web:pc,web1")

	// A computer that moves in the domain stays in its group.
	domain.Computers[2].UnitID = "web"
	read()
	want("moved", "Web / Prod:prod | Webserver:web1,web3 | web:pc,web1")
	plan, err = PlanGroups(ctx, q, "servers", true)
	if err != nil || len(plan.Moved) != 1 || plan.Moved[0].Group != "Web / Prod" {
		t.Errorf("plan = %+v, %v", plan, err)
	}

	// Choosing the unit again brings a deleted group back, for its hosts.
	if err := ChooseUnit(ctx, d, &servers); err != nil {
		t.Fatal(err)
	}
	want("chosen again", "SQL:db | Web / Prod:prod | Webserver:web1,web3 | web:pc,web1")

	if err := ChooseUnit(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	exec(`DELETE FROM ad_group_hosts WHERE host_group_id = $1`, idOf("SQL"))
	exec(`DELETE FROM host_group_memberships WHERE host_group_id = $1`, idOf("SQL"))
	read()
	want("switched off", "SQL: | Web / Prod:prod | Webserver:web1,web3 | web:pc,web1")
}
