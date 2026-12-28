import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, RefreshCw, Server, ShieldAlert } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link, useSearchParams } from "react-router-dom";
import VulnerabilityList from "../components/vulnerabilities/VulnerabilityList";
import VulnerableHosts from "../components/vulnerabilities/VulnerableHosts";
import { useAuth } from "../contexts/AuthContext";
import { useToast } from "../contexts/ToastContext";
import {
	formatError,
	formatRelativeTime,
	vulnerabilitiesAPI,
} from "../utils/api";
import { SEVERITIES, SEVERITY_LABELS } from "../utils/vulnerabilities";

const TABS = [
	{
		id: "cves",
		label: "Vulnerabilities",
		icon: ShieldAlert,
		to: "/vulnerabilities",
	},
	{
		id: "hosts",
		label: "Hosts",
		icon: Server,
		to: "/vulnerabilities?tab=hosts",
	},
];
const POLL_MS = 5000;

const Vulnerabilities = () => {
	const toast = useToast();
	const queryClient = useQueryClient();
	const { canManageSettings } = useAuth();
	const [searchParams, setSearchParams] = useSearchParams();
	const activeTab = searchParams.get("tab") === "hosts" ? "hosts" : "cves";
	const wanted = searchParams.get("severity");
	const severity = SEVERITIES.includes(wanted) ? wanted : "";
	const setSeverity = (value) =>
		setSearchParams(value ? { severity: value } : {}, { replace: true });

	const { data, error } = useQuery({
		queryKey: ["vulnerabilities", "summary"],
		queryFn: () => vulnerabilitiesAPI.summary().then((r) => r.data),
		refetchInterval: (q) => (q.state.data?.running ? POLL_MS : false),
	});
	const reload = () =>
		queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });

	// A finished check changes the lists, not only the summary.
	const running = data?.running ?? false;
	const wasRunning = useRef(false);
	useEffect(() => {
		if (wasRunning.current && !running) {
			queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
		}
		wasRunning.current = running;
	}, [running, queryClient]);

	const onError = (err) => toast.error(formatError(err));
	const sync = useMutation({
		mutationFn: () => vulnerabilitiesAPI.sync(),
		onSuccess: () => {
			toast.success("Looking for new vulnerabilities");
			// The job starts a moment later.
			setTimeout(reload, 1500);
		},
		onError,
	});
	const setEnabled = useMutation({
		mutationFn: (enabled) => vulnerabilitiesAPI.setEnabled(enabled),
		onSuccess: () => {
			reload();
			setTimeout(reload, 1500);
		},
		onError,
	});

	return (
		<div className="min-h-[calc(100vh-var(--app-main-inset))] flex flex-col">
			<div className="flex flex-wrap items-start justify-between gap-3 mb-4">
				<div>
					<h1 className="text-2xl font-semibold text-secondary-900 dark:text-white">
						Vulnerabilities
					</h1>
					<p className="text-sm text-secondary-600 dark:text-white mt-1">
						Known vulnerabilities (CVEs) that are open on your hosts
						{data?.last_success_at &&
							`, updated ${formatRelativeTime(data.last_success_at)}`}
					</p>
				</div>
				{canManageSettings() && data && (
					<div className="flex flex-wrap items-center gap-4">
						<label
							className="flex items-center gap-2 text-sm text-secondary-700 dark:text-white"
							title="Once a day the server downloads public lists from Google Cloud (OSV) and Microsoft. Nothing about your hosts is sent."
						>
							<input
								type="checkbox"
								checked={data.enabled}
								disabled={setEnabled.isPending}
								onChange={(e) => setEnabled.mutate(e.target.checked)}
								className="rounded border-secondary-300 text-primary-600 focus:ring-primary-500"
							/>
							Check daily
						</label>
						{data.enabled && (
							<button
								type="button"
								onClick={() => sync.mutate()}
								disabled={sync.isPending || running}
								className="btn-outline flex items-center gap-2"
							>
								<RefreshCw
									className={`h-4 w-4 ${running ? "animate-spin" : ""}`}
								/>
								{running ? "Checking..." : "Check now"}
							</button>
						)}
					</div>
				)}
			</div>

			{error && (
				<p className="text-danger-600 dark:text-danger-400 mb-4">
					{formatError(error)}
				</p>
			)}
			{data?.enabled && data.last_error && !running && (
				<div
					role="status"
					className="card p-3 mb-4 flex items-start gap-2 text-sm text-warning-800 dark:text-warning-200"
				>
					<AlertTriangle className="h-5 w-5 flex-shrink-0" />
					<p className="break-words min-w-0">
						The last check was not complete, so the lists may be out of date:{" "}
						{data.last_error}
					</p>
				</div>
			)}

			{data && !data.enabled && (
				<div className="card p-8 text-center text-secondary-600 dark:text-white">
					The vulnerability check is switched off.
				</div>
			)}
			{data?.enabled && (
				<>
					<div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 mb-6">
						{SEVERITIES.map((s) => (
							<button
								key={s}
								type="button"
								onClick={() => setSeverity(severity === s ? "" : s)}
								aria-pressed={activeTab === "cves" && severity === s}
								className={`card p-4 text-left hover:shadow-card-hover ${activeTab === "cves" && severity === s ? "ring-2 ring-primary-500" : ""}`}
							>
								<p className="text-sm text-secondary-500 dark:text-white">
									{SEVERITY_LABELS[s]}
								</p>
								<p
									className={`text-xl font-semibold ${s === "critical" && data.counts.critical > 0 ? "text-danger-600 dark:text-danger-400" : "text-secondary-900 dark:text-white"}`}
								>
									{data.counts[s]}
								</p>
							</button>
						))}
						<Link
							to="/vulnerabilities?tab=hosts"
							className="card p-4 hover:shadow-card-hover"
						>
							<p className="text-sm text-secondary-500 dark:text-white">
								Affected hosts
							</p>
							<p className="text-xl font-semibold text-secondary-900 dark:text-white">
								{data.affected_hosts}
							</p>
						</Link>
					</div>

					<nav
						className="flex gap-6 mb-6 border-b border-secondary-200 dark:border-secondary-600"
						aria-label="Vulnerability views"
					>
						{TABS.map(({ id, label, icon: Icon, to }) => (
							<Link
								key={id}
								to={to}
								aria-current={activeTab === id ? "page" : undefined}
								className={`${
									activeTab === id
										? "border-primary-500 text-primary-600 dark:text-primary-400"
										: "border-transparent text-secondary-500 hover:text-secondary-700 hover:border-secondary-300 dark:text-white dark:hover:text-primary-400"
								} -mb-px py-3 px-1 border-b-2 font-medium text-sm flex items-center gap-2`}
							>
								<Icon className="h-4 w-4" />
								{label}
							</Link>
						))}
					</nav>

					{activeTab === "hosts" ? (
						<VulnerableHosts />
					) : (
						<VulnerabilityList
							severity={severity}
							onSeverityChange={setSeverity}
						/>
					)}
				</>
			)}
		</div>
	);
};

export default Vulnerabilities;
