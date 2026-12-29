package activedirectory

import (
	"slices"
	"strings"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
)

// Match says which computer account belongs to a host.
type Match struct {
	Host db.ListADHostsRow
	// Computer is nil if none was found.
	Computer *db.AdComputer
	// Candidates are the accounts that fit when the choice is not clear.
	Candidates []*db.AdComputer
}

// Overview holds the computers of the domain and the hosts together.
type Overview struct {
	Computers []db.AdComputer
	Matches   []Match
	// Hosts lists the hosts of each computer by its ID: one, or several when it is not clear
	// which of them it is.
	Hosts map[string][]db.ListADHostsRow
	// Linked has the computers that belong to exactly one host.
	Linked map[string]bool
}

func splitName(name string) (full, short, domain string) {
	full = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	short, domain, _ = strings.Cut(full, ".")
	return full, short, domain
}

// Combine finds the computer of each host by its name, unless it was chosen by hand. Names that
// fit more than once are left for the user to decide.
func Combine(computers []db.AdComputer, hosts []db.ListADHostsRow) *Overview {
	o := &Overview{Computers: computers, Matches: make([]Match, len(hosts)), Hosts: map[string][]db.ListADHostsRow{}, Linked: map[string]bool{}}
	byID, byName := map[string]*db.AdComputer{}, map[string][]*db.AdComputer{}
	for i := range computers {
		byID[computers[i].ID] = &computers[i]
	}
	for i, h := range hosts {
		o.Matches[i].Host = h
		if !h.ByHand || h.ComputerID == nil {
			continue
		}
		if c := byID[*h.ComputerID]; c != nil {
			o.Matches[i].Computer = c
			o.Hosts[c.ID], o.Linked[c.ID] = []db.ListADHostsRow{h}, true
		}
	}
	for i := range computers {
		c := &computers[i]
		if o.Linked[c.ID] {
			continue
		}
		_, name, _ := splitName(c.Name)
		_, dns, _ := splitName(c.DnsName)
		byName[name] = append(byName[name], c)
		if dns != "" && dns != name {
			byName[dns] = append(byName[dns], c)
		}
	}
	for i, h := range hosts {
		if h.ByHand {
			continue
		}
		fits := computersOf(h, byName)
		o.Matches[i].Candidates = fits
		for _, c := range fits {
			o.Hosts[c.ID] = append(o.Hosts[c.ID], h)
		}
	}
	for i := range o.Matches {
		m := &o.Matches[i]
		if len(m.Candidates) == 1 && len(o.Hosts[m.Candidates[0].ID]) == 1 {
			m.Computer, m.Candidates = m.Candidates[0], nil
			o.Linked[m.Computer.ID] = true
		}
	}
	return o
}

// computersOf returns the computers whose name fits the host. Without a domain in one of the two
// names the first part is enough, but a name with the same domain is a better match.
func computersOf(h db.ListADHostsRow, byName map[string][]*db.AdComputer) []*db.AdComputer {
	name := h.FriendlyName
	if h.Hostname != nil && strings.TrimSpace(*h.Hostname) != "" {
		name = *h.Hostname
	}
	full, short, domain := splitName(name)
	if short == "" || short == "localhost" {
		return nil
	}
	var exact, fits []*db.AdComputer
	for _, c := range byName[short] {
		dns, _, dnsDomain := splitName(c.DnsName)
		switch {
		case domain != "" && dns == full:
			exact = append(exact, c)
		case domain == "" || dnsDomain == "":
			fits = append(fits, c)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return slices.Clip(fits)
}

// MatchOf returns the match of a host, or nil if there is no such host.
func (o *Overview) MatchOf(hostID string) *Match {
	for i := range o.Matches {
		if o.Matches[i].Host.ID == hostID {
			return &o.Matches[i]
		}
	}
	return nil
}
