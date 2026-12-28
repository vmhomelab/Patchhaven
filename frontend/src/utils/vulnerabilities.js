export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"];

export const SEVERITY_LABELS = {
	critical: "Critical",
	high: "High",
	medium: "Medium",
	low: "Low",
	unknown: "Not rated",
};

export const cveUrl = (cve) => `https://www.cve.org/CVERecord?id=${cve}`;

const ADVISORY_URLS = [
	[/^USN-.+/, (n) => `https://ubuntu.com/security/notices/${n}`],
	[
		/^DEBIAN-(CVE-.+)$/,
		(_, cve) => `https://security-tracker.debian.org/tracker/${cve}`,
	],
	[
		/^(?:DSA|DLA)-.+/,
		(n) => `https://security-tracker.debian.org/tracker/${n}`,
	],
	[
		/^ALPINE-(CVE-.+)$/,
		(_, cve) => `https://security.alpinelinux.org/vuln/${cve}`,
	],
	[/^RH[SBE]A-.+/, (n) => `https://access.redhat.com/errata/${n}`],
	[/^RLSA-.+/, (n) => `https://errata.rockylinux.org/${n}`],
	[
		/^CVE-.+/,
		(n) => `https://msrc.microsoft.com/update-guide/vulnerability/${n}`,
	],
];

/** The vendor's page for an advisory, or its entry at OSV. */
export const advisoryUrl = (name) => {
	for (const [pattern, url] of ADVISORY_URLS) {
		const m = name.match(pattern);
		if (m) return url(...m);
	}
	return `https://osv.dev/vulnerability/${encodeURIComponent(name)}`;
};

/** What closes a vulnerability on a host. */
export const fixLabel = ({ fixed_version, fix_note, restart_fixes }) => {
	if (!fixed_version) return "No fix yet";
	if (restart_fixes) return "Installed, restart the host";
	if (fix_note.startsWith("KB")) return fix_note;
	return fix_note ? `${fixed_version} (needs ${fix_note})` : fixed_version;
};
