package homeassistant

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

const (
	upToDate       = "Up to date"
	updatesPending = "Updates pending"
	// Home Assistant cuts the summary at this length.
	maxSummary = 255
	projectURL = "https://github.com/vmhomelab/Patchhaven"
)

// hostView is what Home Assistant is told about a host.
type hostView struct {
	host    db.ListHomeAssistantHostsRow
	updates []db.ListHomeAssistantUpdatesRow
	online  bool
}

type hostMessages struct{ hostID, config, state, update string }

type server struct {
	topics       topics
	url          string // empty when it is not a valid link
	version      string
	allowInstall bool
}

func onOff(on bool) string {
	if on {
		return "ON"
	}
	return "OFF"
}

// webURL returns a base URL that Home Assistant accepts as a link, or "".
func webURL(raw string) string {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return ""
	}
	return u.String()
}

func (s server) messages(v hostView) (hostMessages, error) {
	m := hostMessages{hostID: v.host.ID}
	security := 0
	for _, u := range v.updates {
		if u.IsSecurityUpdate {
			security++
		}
	}
	link := ""
	if s.url != "" {
		link = s.url + "/hosts/" + v.host.ID
	}
	update := map[string]any{
		"installed_version": upToDate, "latest_version": upToDate,
		"release_summary": "", "in_progress": v.host.Patching,
	}
	if len(v.updates) > 0 {
		update["installed_version"] = updatesPending
		update["latest_version"] = updateVersion(v.updates)
		update["release_summary"] = summary(v.updates, security)
	}
	if link != "" {
		update["release_url"] = link
	}
	state := map[string]any{
		"updates": len(v.updates), "security_updates": security,
		"restart": onOff(v.host.NeedsReboot), "agent": onOff(v.online),
		"last_report": v.host.LastUpdate.Time.UTC().Format(time.RFC3339),
	}
	for _, part := range []struct {
		target *string
		value  any
	}{{&m.update, update}, {&m.state, state}, {&m.config, s.config(v, link)}} {
		b, err := json.Marshal(part.value)
		if err != nil {
			return m, err
		}
		*part.target = string(b)
	}
	return m, nil
}

// updateVersion names a set of updates. The code changes with the set, because Home Assistant
// remembers a skipped update by its version.
func updateVersion(updates []db.ListHomeAssistantUpdatesRow) string {
	h := sha256.New()
	for _, u := range updates {
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00", u.Name, u.AvailableVersion)
	}
	return fmt.Sprintf("%s (%s)", count(len(updates), "update"), hex.EncodeToString(h.Sum(nil))[:6])
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// summary names as many packages as fit, security updates first.
func summary(updates []db.ListHomeAssistantUpdatesRow, security int) string {
	out := ""
	if security > 0 {
		out = count(security, "security update") + ". "
	}
	names := make([]string, 0, len(updates))
	for _, wantSecurity := range []bool{true, false} {
		for _, u := range updates {
			if u.IsSecurityUpdate == wantSecurity {
				names = append(names, u.Name)
			}
		}
	}
	const moreRoom = len(" and 99999 more")
	for i, name := range names {
		sep := ", "
		if i == 0 {
			sep = ""
		}
		if utf8.RuneCountInString(out)+len(sep)+utf8.RuneCountInString(name)+moreRoom > maxSummary {
			if i == 0 {
				return strings.TrimSpace(out)
			}
			return fmt.Sprintf("%s and %d more", out, len(names)-i)
		}
		out += sep + name
	}
	return out
}

func (s server) canInstall(h db.ListHomeAssistantHostsRow) bool {
	return s.allowInstall && (!store.IsWindowsOSType(h.OsType) || store.WindowsAgentCanPatch(h.AgentVersion))
}

// config describes the host as a device, see
// https://www.home-assistant.io/integrations/mqtt/#device-discovery-payload.
func (s server) config(v hostView, link string) map[string]any {
	uid := "patchhaven_" + v.host.ID
	device := map[string]any{
		"identifiers": []string{uid}, "name": v.host.FriendlyName, "model": strings.TrimSpace(v.host.OsType + " " + v.host.OsVersion),
	}
	if link != "" {
		device["configuration_url"] = link
	}
	state := s.topics.host(v.host.ID, "state")
	component := func(platform, key, name string, more map[string]any) map[string]any {
		c := map[string]any{"platform": platform, "unique_id": uid + "_" + key, "name": name, "state_topic": state}
		if platform != "update" {
			c["value_template"] = "{{ value_json." + key + " }}"
		}
		for k, value := range more {
			c[k] = value
		}
		return c
	}
	install := map[string]any{"state_topic": s.topics.host(v.host.ID, "update"), "title": "System updates"}
	if s.canInstall(v.host) {
		install["command_topic"] = s.topics.host(v.host.ID, payloadInstall)
		install["payload_install"] = payloadInstall
	}
	return map[string]any{
		"device":             device,
		"origin":             map[string]any{"name": "Patchhaven", "sw_version": s.version, "support_url": projectURL},
		"availability_topic": s.topics.status(),
		"qos":                qosAtLeastOnce,
		"components": map[string]any{
			"update":           component("update", "update", "System updates", install),
			"updates":          component("sensor", "updates", "Pending updates", map[string]any{"state_class": "measurement", "icon": "mdi:package-up"}),
			"security_updates": component("sensor", "security_updates", "Pending security updates", map[string]any{"state_class": "measurement", "icon": "mdi:shield-alert"}),
			"restart":          component("binary_sensor", "restart", "Restart required", map[string]any{"icon": "mdi:restart-alert"}),
			"agent":            component("binary_sensor", "agent", "Agent", map[string]any{"device_class": "connectivity", "entity_category": "diagnostic"}),
			"last_report":      component("sensor", "last_report", "Last report", map[string]any{"device_class": "timestamp", "entity_category": "diagnostic"}),
		},
	}
}
