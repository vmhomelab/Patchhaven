package handler

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// integrationTypePrometheus marks API keys that may only read the metrics endpoint.
const integrationTypePrometheus = "prometheus"

const prometheusContentType = "text/plain; version=0.0.4; charset=utf-8"

// PrometheusHandler serves per-host metrics in the Prometheus text format.
type PrometheusHandler struct {
	hosts *store.HostsStore
}

// NewPrometheusHandler creates a new Prometheus metrics handler.
func NewPrometheusHandler(hosts *store.HostsStore) *PrometheusHandler {
	return &PrometheusHandler{hosts: hosts}
}

// Metrics handles GET /prometheus/metrics.
func (h *PrometheusHandler) Metrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hosts, groups, stats, err := h.hosts.ListForScopedApi(ctx, nil, true)
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to fetch metrics")
		return
	}
	w.Header().Set("Content-Type", prometheusContentType)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, renderHostMetrics(hosts, groups, stats, h.hosts.StaleCutoff(ctx)))
}

type metricFamily struct {
	name, help string
	samples    strings.Builder
}

// add appends one sample. labels alternates label names and values.
func (f *metricFamily) add(value float64, labels ...string) {
	f.samples.WriteString(f.name)
	for i := 0; i+1 < len(labels); i += 2 {
		if i == 0 {
			f.samples.WriteByte('{')
		} else {
			f.samples.WriteByte(',')
		}
		f.samples.WriteString(labels[i] + `="` + labelEscaper.Replace(labels[i+1]) + `"`)
	}
	if len(labels) > 0 {
		f.samples.WriteByte('}')
	}
	f.samples.WriteString(" " + strconv.FormatFloat(value, 'f', -1, 64) + "\n")
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// renderHostMetrics leaves out values that are not known yet, so that a host
// without data does not look like a host without pending updates.
func renderHostMetrics(hosts []models.Host, groups map[string][]models.HostGroup, stats map[string]store.HostPackageStats, staleCutoff time.Time) string {
	var families []*metricFamily
	gauge := func(name, help string) *metricFamily {
		f := &metricFamily{name: name, help: help}
		families = append(families, f)
		return f
	}
	total := gauge("patchhaven_hosts", "Number of hosts in Patchhaven.")
	info := gauge("patchhaven_host_info", "Host details as labels, always 1.")
	group := gauge("patchhaven_host_group_info", "Host group membership, always 1. One series per host and group.")
	reporting := gauge("patchhaven_host_reporting", "1 if the host reported within the last two update intervals, 0 otherwise.")
	lastReport := gauge("patchhaven_host_last_report_timestamp_seconds", "Unix time of the last report from the host.")
	installed := gauge("patchhaven_host_installed_packages", "Number of installed packages.")
	updates := gauge("patchhaven_host_pending_updates", "Number of pending updates, security updates included.")
	security := gauge("patchhaven_host_pending_security_updates", "Number of pending security updates.")
	reboot := gauge("patchhaven_host_reboot_required", "1 if the host needs a restart, 0 otherwise.")
	diskSize := gauge("patchhaven_host_disk_size_bytes", "Size of the volume in bytes.")
	diskUsed := gauge("patchhaven_host_disk_used_bytes", "Used space on the volume in bytes.")
	diskFree := gauge("patchhaven_host_disk_free_bytes", "Free space on the volume in bytes.")
	diskRatio := gauge("patchhaven_host_disk_used_ratio", "Used share of the volume, from 0 to 1.")

	total.add(float64(len(hosts)))
	for i := range hosts {
		host := &hosts[i]
		id := []string{"host_id", host.ID, "host", host.FriendlyName}
		with := func(labels ...string) []string {
			return append(id[:len(id):len(id)], labels...)
		}

		info.add(1, with(
			"hostname", deref(host.Hostname),
			"ip", deref(host.IP),
			"os_type", host.OSType,
			"os_version", host.OSVersion,
			"agent_version", deref(host.AgentVersion),
		)...)
		for _, g := range groups[host.ID] {
			group.add(1, with("group", g.Name)...)
		}

		active := store.EffectiveStatus(host.Status, host.LastUpdate, staleCutoff) == store.StatusActive
		reporting.add(boolValue(active), id...)
		if !host.HasReported() {
			continue
		}
		lastReport.add(float64(host.LastUpdate.Unix()), id...)
		reboot.add(boolValue(host.NeedsReboot != nil && *host.NeedsReboot), id...)

		if st, ok := stats[host.ID]; ok {
			installed.add(float64(st.Total), id...)
			updates.add(float64(st.Outdated), id...)
			security.add(float64(st.Security), id...)
		}

		// Prometheus rejects repeated series, and a volume can be listed twice.
		seen := map[[2]string]bool{}
		for _, d := range models.ParseDiskDetails(host.DiskDetails) {
			percent, ok := d.Usage()
			key := [2]string{d.Name, d.MountPoint}
			if !ok || seen[key] {
				continue
			}
			seen[key] = true
			labels := with("device", d.Name, "mountpoint", d.MountPoint)
			diskRatio.add(percent/100, labels...)
			if d.TotalBytes > 0 {
				diskSize.add(float64(d.TotalBytes), labels...)
				diskUsed.add(float64(d.UsedBytes), labels...)
				diskFree.add(float64(d.FreeBytes), labels...)
			}
		}
	}

	var out strings.Builder
	for _, f := range families {
		if f.samples.Len() == 0 {
			continue
		}
		out.WriteString("# HELP " + f.name + " " + f.help + "\n# TYPE " + f.name + " gauge\n" + f.samples.String())
	}
	return out.String()
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
