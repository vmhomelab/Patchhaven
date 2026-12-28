package handler

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/homeassistant"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/netguard"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

const (
	maxBrokerField            = 500
	installNotAllowed         = "Installing updates from Home Assistant needs the permission to manage patching"
	enterBrokerPasswordAgain  = "Enter the password again when you change the address or the user name"
	brokerPasswordUnavailable = "The saved password cannot be read any more. Enter it again"
)

var (
	brokerHost      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`)
	discoveryPrefix = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
)

type homeAssistantService interface{ Wake() }

// HomeAssistantHandler manages the connection to the MQTT broker of Home Assistant.
type HomeAssistantHandler struct {
	db          database.DBProvider
	permissions *store.PermissionsStore
	audit       *store.AuditLogsStore
	enc         *util.Encryption
	service     homeAssistantService
	check       func(context.Context, homeassistant.Broker) error
	log         *slog.Logger
}

// NewHomeAssistantHandler creates the handler.
func NewHomeAssistantHandler(db database.DBProvider, permissions *store.PermissionsStore, audit *store.AuditLogsStore, enc *util.Encryption, service homeAssistantService, log *slog.Logger) *HomeAssistantHandler {
	return &HomeAssistantHandler{db: db, permissions: permissions, audit: audit, enc: enc, service: service, check: homeassistant.Check, log: log}
}

type homeAssistantRequest struct {
	Enabled         bool   `json:"enabled"`
	Host            string `json:"host"`
	Port            int32  `json:"port"`
	UseTLS          bool   `json:"use_tls"`
	CertFingerprint string `json:"cert_fingerprint"`
	Username        string `json:"username"`
	// Password may be empty to keep the saved one.
	Password         string `json:"password"`
	DiscoveryPrefix  string `json:"discovery_prefix"`
	AllowInstall     bool   `json:"allow_install"`
	SnapshotKeepDays *int32 `json:"snapshot_keep_days"`
	SnapshotOptional bool   `json:"snapshot_optional"`
}

// validate cleans the request up and returns what is wrong with it, or "".
func (req *homeAssistantRequest) validate() string {
	req.Host, req.Username, req.DiscoveryPrefix = strings.TrimSpace(req.Host), strings.TrimSpace(req.Username), strings.TrimSpace(req.DiscoveryPrefix)
	if req.DiscoveryPrefix == "" {
		req.DiscoveryPrefix = "homeassistant"
	}
	if !req.UseTLS {
		req.CertFingerprint = ""
	}
	if req.Username == "" {
		req.Password = ""
	}
	switch {
	case req.Host == "" && !req.Enabled:
	case len(req.Host) > maxBrokerField || !brokerHost.MatchString(req.Host):
		return "Enter the address of the MQTT broker without a port, such as homeassistant.local"
	}
	switch {
	case req.Port < 1 || req.Port > 65535:
		return "The port must be between 1 and 65535"
	case len(req.Username) > maxBrokerField || len(req.Password) > maxBrokerField:
		return "The user name or the password is too long"
	case len(req.DiscoveryPrefix) > maxBrokerField || !discoveryPrefix.MatchString(req.DiscoveryPrefix):
		return "The discovery prefix may only have letters, digits, - and _"
	case req.CertFingerprint != "" && !certFingerprint.MatchString(req.CertFingerprint):
		return "Invalid certificate fingerprint"
	case !validSnapshotDays(req.SnapshotKeepDays):
		return invalidSnapshotDays
	}
	if req.Enabled {
		if err := netguard.ValidateLocalURL("http://" + net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))); err != nil {
			return "Invalid address: " + err.Error()
		}
	}
	return ""
}

func homeAssistantResponse(s db.HomeAssistantSetting) map[string]any {
	return map[string]any{
		"enabled": s.Enabled, "host": s.Host, "port": s.Port, "use_tls": s.UseTls, "cert_fingerprint": s.CertFingerprint,
		"username": s.Username, "password_set": s.Password != "", "discovery_prefix": s.DiscoveryPrefix,
		"allow_install": s.AllowInstall, "snapshot_keep_days": s.SnapshotKeepDays, "snapshot_optional": !s.SnapshotRequired,
		"connected": s.Connected, "last_error": s.LastError,
	}
}

// Get handles GET /settings/home-assistant.
func (h *HomeAssistantHandler) Get(w http.ResponseWriter, r *http.Request) {
	s, err := h.db.DB(r.Context()).Queries.GetHomeAssistantSettings(r.Context())
	if err != nil {
		h.fail(w, "load settings", err)
		return
	}
	JSON(w, http.StatusOK, homeAssistantResponse(s))
}

// Update handles PUT /settings/home-assistant. It saves an enabled connection only if it works.
func (h *HomeAssistantHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req homeAssistantRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if msg := req.validate(); msg != "" {
		Error(w, http.StatusBadRequest, msg)
		return
	}
	// Whoever controls the broker can start updates, so this applies to every change.
	if req.AllowInstall && !roleHas(r, h.permissions, func(p *models.RolePermission) bool { return p.CanManagePatching }) {
		Error(w, http.StatusForbidden, installNotAllowed)
		return
	}
	q := h.db.DB(r.Context()).Queries
	old, err := q.GetHomeAssistantSettings(r.Context())
	if err != nil {
		h.fail(w, "load settings", err)
		return
	}
	saved, msg := h.password(&req, old)
	if msg != "" {
		Error(w, http.StatusBadRequest, msg)
		return
	}
	if req.Enabled && !h.works(w, r, req) {
		return
	}
	s, err := q.UpdateHomeAssistantSettings(r.Context(), db.UpdateHomeAssistantSettingsParams{
		Enabled: req.Enabled, Host: req.Host, Port: req.Port, UseTls: req.UseTLS, CertFingerprint: req.CertFingerprint,
		Username: req.Username, Password: saved, DiscoveryPrefix: req.DiscoveryPrefix, AllowInstall: req.AllowInstall,
		SnapshotKeepDays: req.SnapshotKeepDays, SnapshotRequired: !req.SnapshotOptional,
	})
	if err != nil {
		h.fail(w, "save settings", err)
		return
	}
	h.service.Wake()
	actor, _ := r.Context().Value(middleware.UserIDKey).(string)
	meta := map[string]any{"enabled": s.Enabled, "host": s.Host, "port": s.Port, "use_tls": s.UseTls, "username": s.Username, "allow_install": s.AllowInstall}
	if err := h.audit.Record(r.Context(), newAuditEntry(r, "home_assistant_updated", actor, "", true, meta)); err != nil {
		h.log.Error("home assistant: audit", "error", err)
	}
	JSON(w, http.StatusOK, homeAssistantResponse(s))
}

// password completes req with the saved password and returns it encrypted, or what is wrong.
func (h *HomeAssistantHandler) password(req *homeAssistantRequest, old db.HomeAssistantSetting) (string, string) {
	if req.Username == "" {
		return "", ""
	}
	if h.enc == nil {
		return "", "The server has no key to encrypt the password with"
	}
	if req.Password != "" {
		saved, err := h.enc.Encrypt(req.Password)
		if err != nil {
			h.log.Error("home assistant: encrypt password", "error", err)
			return "", "The password could not be encrypted"
		}
		return saved, ""
	}
	if old.Password == "" {
		return "", ""
	}
	// Otherwise the saved password could be sent to a server of someone's choice.
	if req.Host != old.Host || req.Port != old.Port || req.Username != old.Username || old.UseTls && !req.UseTLS {
		return "", enterBrokerPasswordAgain
	}
	var err error
	if req.Password, err = h.enc.Decrypt(old.Password); err != nil {
		return "", brokerPasswordUnavailable
	}
	return old.Password, ""
}

// works signs in to the broker. When its certificate is not trusted, it answers with the
// fingerprint, for the user to confirm.
func (h *HomeAssistantHandler) works(w http.ResponseWriter, r *http.Request, req homeAssistantRequest) bool {
	err := h.check(r.Context(), homeassistant.Broker{
		Host: req.Host, Port: int(req.Port), TLS: req.UseTLS, Username: req.Username, Password: req.Password, Fingerprint: req.CertFingerprint,
	})
	var cert *hypervisor.CertificateError
	switch {
	case errors.As(err, &cert):
		JSON(w, http.StatusConflict, map[string]any{
			"error":       "The certificate of the broker is not trusted",
			"certificate": map[string]any{"fingerprint": cert.Fingerprint, "subject": cert.Subject, "not_after": cert.NotAfter.UTC().Format(time.RFC3339)},
		})
	case err != nil:
		Error(w, http.StatusBadGateway, "The connection does not work: "+homeassistant.Problem(err))
	}
	return err == nil
}

func (h *HomeAssistantHandler) fail(w http.ResponseWriter, action string, err error) {
	h.log.Error("home assistant: "+action, "error", err)
	Error(w, http.StatusInternalServerError, "The Home Assistant settings could not be processed")
}
