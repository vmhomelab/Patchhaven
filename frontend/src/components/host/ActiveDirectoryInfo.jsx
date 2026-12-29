import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Edit, Network } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import {
	activeDirectoryAPI,
	formatDate,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import InfoTooltip from "../ui/InfoTooltip";
import AdHostModal from "./AdHostModal";

const useAdHost = (hostId) =>
	useQuery({
		queryKey: ["inventory", "ad", "host", hostId],
		queryFn: () => activeDirectoryAPI.host(hostId).then((r) => r.data),
	});

export const LogonHint = () => (
	<InfoTooltip
		label="About the last sign-in"
		content="The domain updates this time only every 9 to 14 days, so the computer may have signed in later."
	/>
);

const lastLogon = (computer) =>
	computer.last_logon_at
		? `${formatDate(computer.last_logon_at)} (${formatRelativeTime(computer.last_logon_at)})`
		: "Never";

/** The computer account of a host, in short, for its main page. */
export const AdSummary = ({ hostId }) => {
	const { data } = useAdHost(hostId);
	const computer = data?.computer;
	if (!computer) return null;
	return (
		<div>
			<p className="text-xs text-secondary-500 dark:text-white mb-1.5">
				Active Directory
			</p>
			<Link
				to={`/inventory/hosts/${hostId}`}
				className="font-medium text-sm text-primary-600 dark:text-primary-400 hover:underline break-words"
			>
				{computer.ou || computer.name}
			</Link>
			{[
				computer.description,
				computer.managed_by && `Managed by ${computer.managed_by}`,
				!computer.enabled && "Account is disabled",
			]
				.filter(Boolean)
				.map((line) => (
					<p
						key={line}
						className="text-xs text-secondary-600 dark:text-secondary-300 break-words"
					>
						{line}
					</p>
				))}
		</div>
	);
};

const Note = ({ children }) => (
	<p className="text-sm text-secondary-600 dark:text-secondary-300">
		{children}
	</p>
);

const emptyNote = ({ mode, candidates }) => {
	if (mode === "none") return "This host has no computer account.";
	if (mode === "computer")
		return "The chosen computer account is no longer in the domain, or outside the search base.";
	if (candidates.length > 0)
		return `The name fits more than one host or computer account (${candidates.map((c) => c.name).join(", ")}). Choose the right one.`;
	return "No computer account has the name of this host.";
};

/** Everything the domain knows about a host. Shows nothing without a connection. */
export const HostActiveDirectory = ({ hostId, hostName }) => {
	const { canManageHosts } = useAuth();
	const queryClient = useQueryClient();
	const { data, error } = useAdHost(hostId);
	const [choosing, setChoosing] = useState(false);
	if (!error && !data?.connected) return null;
	const computer = data?.computer;

	return (
		<section className="card p-4">
			<div className="flex items-start justify-between gap-3 mb-3">
				<h2 className="text-lg font-semibold text-secondary-900 dark:text-white flex items-center gap-2">
					<Network className="h-5 w-5 text-primary-600 dark:text-primary-400" />
					Active Directory
				</h2>
				{data && canManageHosts() && (
					<button
						type="button"
						onClick={() => setChoosing(true)}
						aria-label="Choose the computer account"
						title="Choose the computer account"
						className="btn-outline p-2"
					>
						<Edit className="h-4 w-4" />
					</button>
				)}
			</div>
			{error && (
				<p className="text-sm text-danger-600 dark:text-danger-400">
					{formatError(error)}
				</p>
			)}
			{data && !computer && <Note>{emptyNote(data)}</Note>}
			{computer && (
				<dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
					{[
						[
							"Computer account",
							computer.enabled ? computer.name : `${computer.name} (disabled)`,
						],
						["Organizational unit", computer.ou || "-"],
						["Description", computer.description || "-"],
						["Managed by", computer.managed_by || "-"],
						[
							"Last sign-in to the domain",
							<>
								{lastLogon(computer)} <LogonHint />
							</>,
						],
					].map(([label, value]) => (
						<div key={label} className="contents">
							<dt className="text-secondary-500 dark:text-secondary-300">
								{label}
							</dt>
							<dd className="text-secondary-900 dark:text-white break-words min-w-0">
								{value}
							</dd>
						</div>
					))}
				</dl>
			)}
			{choosing && (
				<AdHostModal
					hostId={hostId}
					hostName={hostName}
					current={data}
					onClose={(saved) => {
						setChoosing(false);
						if (saved)
							queryClient.invalidateQueries({ queryKey: ["inventory", "ad"] });
					}}
				/>
			)}
		</section>
	);
};
