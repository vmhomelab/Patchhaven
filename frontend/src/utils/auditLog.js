const EVENT_LABELS = {
	ad_connection_deleted: "Active Directory connection deleted",
	ad_connection_saved: "Active Directory connection saved",
	ad_groups_changed: "Host groups from Active Directory changed",
	ad_groups_filled: "Host groups filled from Active Directory",
	ad_host_changed: "Computer account of a host changed",
	api_token_created: "API token created",
	api_token_updated: "API token updated",
	api_token_deleted: "API token deleted",
	ai_settings_updated: "AI settings updated",
	host_command_powershell: "PowerShell script started",
	host_command_reboot: "Restart started",
	host_command_uninstall_update: "Update uninstall started",
	host_command_unblock_update: "Update unblocked",
	host_command_docker_update: "Container update started",
	host_command_cancelled: "Host command cancelled",
	host_vm_assigned: "VM assigned to host",
	host_vm_reset: "VM assignment reset",
	host_vms_matched: "VMs matched to hosts",
	host_vnc_saved: "VNC server saved",
	host_vnc_deleted: "VNC server deleted",
	prtg_host_changed: "PRTG devices of a host changed",
	prtg_server_created: "PRTG connection added",
	prtg_server_updated: "PRTG connection changed",
	prtg_server_deleted: "PRTG connection deleted",
	rdp_session_opened: "RDP session opened",
	ssh_terminal_opened: "SSH terminal opened",
	sso_fallback_login: "Password login while SSO was unreachable",
	sso_fallback_refused: "Password login refused while SSO was unreachable",
	sso_settings_imported: "SSO settings imported",
	sso_settings_updated: "SSO settings updated",
	tfa_backup_codes_regenerated: "2FA backup codes regenerated",
	tfa_disabled: "2FA disabled",
	tfa_enabled: "2FA enabled",
	user_oidc_unlink: "SSO identity unlinked",
	user_tfa_reset: "2FA of a user reset",
	home_assistant_updated: "Home Assistant settings changed",
	vulnerability_check_switched: "Vulnerability check switched",
	vm_console_opened: "VM console opened",
	vm_rollback_requested: "VM rollback started",
	vm_snapshot_deleted: "VM snapshot deleted",
};

const sentence = (id) => {
	const text = id.replace(/_/g, " ").trim();
	return text.charAt(0).toUpperCase() + text.slice(1);
};

/** What happened, in words. Events without a label of their own are spelled out. */
export const auditEventLabel = (event) =>
	EVENT_LABELS[event] || sentence(event);

const formatValue = (value) => {
	if (value === null || value === undefined || value === "") return "empty";
	if (value === true) return "on";
	if (value === false) return "off";
	if (Array.isArray(value)) return value.map(formatValue).join(", ");
	if (typeof value === "object")
		return Object.entries(value)
			.map(([key, v]) => `${sentence(key)}: ${formatValue(v)}`)
			.join(", ");
	return String(value);
};

// Ids say nothing to a reader, and the name of the target has its own column.
const isHidden = (key) =>
	/(^|_)ids?$/.test(key) || key === "changes" || key === "count";

/** The details of an entry as lines of { label, text }. */
export const auditDetails = ({ details, target_name: target }) => {
	if (!details) return [];
	const lines = [];
	const changes = details.changes;
	if (changes && typeof changes === "object" && !Array.isArray(changes)) {
		for (const [key, change] of Object.entries(changes)) {
			const isPair =
				change !== null && typeof change === "object" && "to" in change;
			let text = "changed";
			if (isPair)
				text = `${formatValue(change.from)} → ${formatValue(change.to)}`;
			else if (change === null || typeof change !== "object")
				text = formatValue(change);
			lines.push({ label: sentence(key), text });
		}
	}
	for (const [key, value] of Object.entries(details)) {
		if (isHidden(key) || value === target || changes?.[key]) continue;
		if (value === null || value === "" || value?.length === 0) continue;
		lines.push({ label: sentence(key), text: formatValue(value) });
	}
	return lines;
};

/** What was changed, or how many things if it was more than one. */
export const auditTarget = ({ details, target_name: target }) =>
	target || (details?.count > 1 ? `${details.count} items` : "");
