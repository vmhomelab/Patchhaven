const noteFor = ({ status, incomplete, os_type, os_version }) => {
	if (status === "unsupported") {
		return `Not checked: there is no list of vulnerabilities for ${[os_type, os_version].filter(Boolean).join(" ") || "this operating system"}.`;
	}
	if (status === "pending") {
		return "The list for this operating system is being downloaded.";
	}
	if (status !== "ok") return "Not checked yet.";
	if (incomplete) {
		return "Incomplete until the agent on this host is updated and has sent a report.";
	}
	return null;
};

/** Says why the vulnerabilities of a host are missing or incomplete. */
const HostCheckNote = ({ host }) => {
	const note = noteFor(host);
	return note ? (
		<p className="text-sm text-secondary-600 dark:text-secondary-300">{note}</p>
	) : null;
};

export default HostCheckNote;
