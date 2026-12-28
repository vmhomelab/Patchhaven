import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import {
	formatError,
	formatRelativeTime,
	vulnerabilitiesAPI,
} from "../../utils/api";
import HostCheckNote from "./HostCheckNote";
import VulnerabilityList from "./VulnerabilityList";

/** The open CVEs of one host. */
const HostVulnerabilities = ({ hostId }) => {
	const [severity, setSeverity] = useState("");
	const { data, isLoading, error } = useQuery({
		queryKey: ["vulnerabilities", "host", hostId],
		queryFn: () => vulnerabilitiesAPI.host(hostId).then((r) => r.data),
	});
	const text = "text-sm text-secondary-600 dark:text-secondary-300";
	if (isLoading) return <p className={text}>Loading vulnerabilities...</p>;
	if (error) {
		return (
			<p className="text-sm text-danger-600 dark:text-danger-400">
				{formatError(error)}
			</p>
		);
	}
	const { counts, status, checked_at } = data;
	return (
		<div className="space-y-4">
			{status === "ok" && (
				<p className={text}>
					{counts.total} open, {counts.critical} of them critical and{" "}
					{counts.high} high. A fix is available for {counts.fixable}. Checked{" "}
					{formatRelativeTime(checked_at)}.
				</p>
			)}
			<HostCheckNote host={data} />
			{status === "ok" && (
				<VulnerabilityList
					hostId={hostId}
					severity={severity}
					onSeverityChange={setSeverity}
				/>
			)}
		</div>
	);
};

export default HostVulnerabilities;
