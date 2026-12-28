package prtgpause

import (
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/prtg"
)

// machine is what a host can be recognized by.
type machine struct {
	ips   map[netip.Addr]bool
	names map[string]bool
}

func usableIP(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return ip, false
	}
	ip = ip.Unmap().WithZone("")
	return ip, !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast()
}

func normalizeName(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "localhost" {
		return ""
	}
	return name
}

func machineOf(h db.ListPRTGHostsRow) machine {
	m := machine{ips: map[netip.Addr]bool{}, names: map[string]bool{}}
	var interfaces []struct {
		Addresses []struct {
			Address string `json:"address"`
		} `json:"addresses"`
	}
	_ = json.Unmarshal(h.NetworkInterfaces, &interfaces)
	var ips []string
	for _, i := range interfaces {
		for _, a := range i.Addresses {
			ips = append(ips, a.Address)
		}
	}
	if h.Ip != nil {
		ips = append(ips, *h.Ip)
	}
	for _, raw := range ips {
		if ip, ok := usableIP(raw); ok {
			m.ips[ip] = true
		}
	}
	names := []string{h.FriendlyName}
	if h.Hostname != nil {
		names = append(names, *h.Hostname)
	}
	for _, raw := range names {
		if name := normalizeName(raw); name != "" {
			m.names[name] = true
		}
	}
	return m
}

// has reports whether the address of a device belongs to the machine. A name without a domain
// also fits one with a domain.
func (m machine) has(address string) bool {
	if _, err := netip.ParseAddr(strings.TrimSpace(address)); err == nil {
		ip, ok := usableIP(address)
		return ok && m.ips[ip]
	}
	name := normalizeName(address)
	if name == "" {
		return false
	}
	short, _, full := strings.Cut(name, ".")
	for own := range m.names {
		ownShort, _, ownFull := strings.Cut(own, ".")
		if own == name || short == ownShort && (!full || !ownFull) {
			return true
		}
	}
	return false
}

// matchDevices finds the devices of each host by their address. A device that fits several
// hosts is left out, because its sensors would be paused for the wrong one.
func matchDevices(hosts []db.ListPRTGHostsRow, devices []prtg.Device) map[string][]prtg.Device {
	machines := make([]machine, len(hosts))
	for i, h := range hosts {
		machines[i] = machineOf(h)
	}
	found := map[string][]prtg.Device{}
	for _, d := range devices {
		owner, count := "", 0
		for i, m := range machines {
			if m.has(d.Address) {
				owner, count = hosts[i].ID, count+1
			}
		}
		if count == 1 {
			found[owner] = append(found[owner], d)
		}
	}
	return found
}
