package activedirectory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	groupColor = "#3B82F6"
	// maxAuditHosts is how many hosts one audit record names.
	maxAuditHosts = 100
)

// GroupPlan says which host groups come from the organizational units below one of them, and
// which hosts are put into them. A host belongs to the unit that its computer is directly in.
type GroupPlan struct {
	Units []PlannedUnit
	// Outside are the hosts directly in the chosen unit, which get no group.
	Outside []db.ListADHostsRow
	// Moved are hosts whose computer is in another unit by now. They stay in their group.
	Moved []MovedHost
}

// PlannedUnit is an organizational unit and its host group.
type PlannedUnit struct {
	OU   db.AdOu
	Name string // of the group
	// GroupID is empty if there is no group yet. It is made for the first host.
	GroupID string
	// Deleted is set if the user has deleted the group.
	Deleted bool
	Hosts   []db.ListADHostsRow // all hosts of the unit
	Add     []db.ListADHostsRow // those that were never put into a group
}

// MovedHost is a host that no longer fits the group it was put into.
type MovedHost struct {
	Host  db.ListADHostsRow
	Group string
	OU    string
}

// groupState is what a plan is made from.
type groupState struct {
	overview *Overview
	units    []db.AdOu
	made     []db.AdOuGroup
	hosts    []db.AdGroupHost
	groups   []db.HostGroup
}

func loadGroupState(ctx context.Context, q *db.Queries) (s groupState, err error) {
	if s.overview, err = Load(ctx, q); err != nil {
		return s, err
	}
	if s.units, err = q.ListADOUs(ctx); err != nil {
		return s, err
	}
	if s.made, err = q.ListADOUGroups(ctx); err != nil {
		return s, err
	}
	if s.hosts, err = q.ListADGroupHosts(ctx); err != nil {
		return s, err
	}
	s.groups, err = q.ListHostGroups(ctx)
	return s, err
}

// plan returns nil if the unit does not exist. again makes groups again that the user has deleted.
func (s groupState) plan(ouID string, again bool) *GroupPlan {
	top := slices.IndexFunc(s.units, func(u db.AdOu) bool { return u.ID == ouID })
	if top < 0 {
		return nil
	}
	base := s.units[top].Path
	names, taken := map[string]string{}, map[string]bool{}
	for _, g := range s.groups {
		names[g.ID], taken[strings.ToLower(g.Name)] = g.Name, true
	}
	made := map[string]*string{}
	for _, m := range s.made {
		made[m.OuID] = m.HostGroupID
	}
	placed := map[string]string{}
	for _, h := range s.hosts {
		placed[h.HostID] = h.HostGroupID
	}
	members := map[string][]db.ListADHostsRow{}
	for _, m := range s.overview.Matches {
		if m.Computer != nil && m.Computer.OuID != nil {
			members[*m.Computer.OuID] = append(members[*m.Computer.OuID], m.Host)
		}
	}

	p := &GroupPlan{Outside: members[ouID]}
	for _, u := range s.units {
		if len(u.Path) <= len(base) || !slices.Equal(u.Path[:len(base)], base) {
			continue
		}
		unit := PlannedUnit{OU: u, Hosts: members[u.ID]}
		groupID, known := made[u.ID]
		switch {
		case known && groupID != nil:
			unit.GroupID, unit.Name = *groupID, names[*groupID]
		case known && !again:
			unit.Deleted = true
			unit.Name = strings.Join(u.Path[len(base):], " / ")
		default:
			unit.Name = freeName(strings.Join(u.Path[len(base):], " / "), taken)
			taken[strings.ToLower(unit.Name)] = true
		}
		for _, h := range unit.Hosts {
			group, before := placed[h.ID]
			switch {
			case before && group != unit.GroupID:
				p.Moved = append(p.Moved, MovedHost{Host: h, Group: names[group], OU: strings.Join(u.Path, " / ")})
			case !before && !unit.Deleted:
				unit.Add = append(unit.Add, h)
			}
		}
		p.Units = append(p.Units, unit)
	}
	return p
}

// freeName keeps away from groups that exist already, because schedules may depend on them.
func freeName(name string, taken map[string]bool) string {
	if !taken[strings.ToLower(name)] {
		return name
	}
	for i := 1; ; i++ {
		candidate := name + " (AD)"
		if i > 1 {
			candidate = fmt.Sprintf("%s (AD %d)", name, i)
		}
		if !taken[strings.ToLower(candidate)] {
			return candidate
		}
	}
}

// PlanGroups says what would happen if the unit was chosen, or nil if there is no such unit.
// current is true for the unit that is in use.
func PlanGroups(ctx context.Context, q *db.Queries, ouID string, current bool) (*GroupPlan, error) {
	s, err := loadGroupState(ctx, q)
	if err != nil {
		return nil, err
	}
	return s.plan(ouID, !current), nil
}

// ErrNoUnit means that the chosen organizational unit does not exist.
var ErrNoUnit = errors.New("the organizational unit does not exist any more")

// ChooseUnit makes host groups from the units below one, now and after each read of the domain.
// Nil stops that and leaves the groups as they are.
func ChooseUnit(ctx context.Context, d *database.DB, ouID *string) error {
	return groupTx(ctx, d, func(q *db.Queries) error {
		if _, err := q.SetADGroupOU(ctx, ouID); err != nil || ouID == nil {
			return err
		}
		return q.ForgetDeletedADOUGroups(ctx)
	}, true)
}

// UpdateGroups makes groups for units with their first host, and puts new hosts into theirs.
func UpdateGroups(ctx context.Context, d *database.DB) error {
	return groupTx(ctx, d, func(*db.Queries) error { return nil }, false)
}

func groupTx(ctx context.Context, d *database.DB, prepare func(*db.Queries) error, mustExist bool) error {
	tx, err := d.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := d.Queries.WithTx(tx)
	if _, err := q.LockADConnection(ctx); errors.Is(err, pgx.ErrNoRows) {
		if mustExist {
			return ErrNoUnit
		}
		return nil
	} else if err != nil {
		return err
	}
	if err := prepare(q); err != nil {
		return err
	}
	conn, err := q.GetADConnection(ctx)
	if err != nil {
		return err
	}
	var changes map[string]any
	if conn.GroupOuID != nil {
		s, err := loadGroupState(ctx, q)
		if err != nil {
			return err
		}
		plan := s.plan(*conn.GroupOuID, false)
		if plan == nil {
			if mustExist {
				return ErrNoUnit
			}
			return nil
		}
		if changes, err = plan.apply(ctx, q); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil || changes == nil {
		return err
	}
	return store.NewAuditLogsStore(d).Record(ctx, store.AuditEntry{Event: "ad_groups_filled", ActorName: "Active Directory", Success: true, Metadata: changes})
}

// apply returns what it changed for the audit log, or nil.
func (p *GroupPlan) apply(ctx context.Context, q *db.Queries) (map[string]any, error) {
	var created, added []string
	for _, u := range p.Units {
		if len(u.Add) == 0 {
			continue
		}
		if u.GroupID == "" {
			u.GroupID = uuid.New().String()
			description, color, now := "From Active Directory: "+strings.Join(u.OU.Path, " / "), groupColor, pgtime.From(time.Now())
			if err := q.CreateHostGroup(ctx, db.CreateHostGroupParams{ID: u.GroupID, Name: u.Name, Description: &description, Color: &color, CreatedAt: now, UpdatedAt: now}); err != nil {
				return nil, err
			}
			if err := q.SaveADOUGroup(ctx, db.SaveADOUGroupParams{OuID: u.OU.ID, HostGroupID: &u.GroupID}); err != nil {
				return nil, err
			}
			created = append(created, u.Name)
		}
		for _, h := range u.Add {
			if err := q.AddADGroupHost(ctx, db.AddADGroupHostParams{HostID: h.ID, HostGroupID: u.GroupID}); err != nil {
				return nil, err
			}
			added = append(added, h.FriendlyName+" → "+u.Name)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	named := added[:min(len(added), maxAuditHosts)]
	return map[string]any{"new_groups": created, "hosts_added": len(added), "hosts": named}, nil
}
