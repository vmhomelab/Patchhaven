package handler

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/alerts"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/osupport"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// OSSupportHandler tells until when the operating systems of the hosts get security updates.
type OSSupportHandler struct {
	db          database.DBProvider
	alertConfig *store.AlertConfigStore
	log         *slog.Logger
}

// NewOSSupportHandler creates the handler.
func NewOSSupportHandler(db database.DBProvider, alertConfig *store.AlertConfigStore, log *slog.Logger) *OSSupportHandler {
	return &OSSupportHandler{db: db, alertConfig: alertConfig, log: log}
}

// List handles GET /hosts/os-support. Hosts whose end of support is not known are left out.
func (h *OSSupportHandler) List(w http.ResponseWriter, r *http.Request) {
	hosts, err := store.HostOperatingSystems(r.Context(), h.db)
	if err != nil {
		h.log.Error("os support: list hosts", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the operating systems")
		return
	}
	// Without its config the warning uses the default number of days.
	cfg, err := h.alertConfig.GetByType(r.Context(), alerts.OSSupportEnding)
	if err != nil {
		cfg = nil
	}
	now := time.Now()
	supported := make(map[string]*osupport.Support, len(hosts))
	for _, host := range hosts {
		if s := osupport.Default.Lookup(host.OSType, host.OSVersion, host.KernelVersion, now); s != nil {
			supported[host.ID] = s
		}
	}
	JSON(w, http.StatusOK, map[string]any{"warn_days": alerts.OSSupportWarnDays(cfg), "hosts": supported})
}
