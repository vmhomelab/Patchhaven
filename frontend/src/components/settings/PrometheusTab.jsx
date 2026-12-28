import {
	Activity,
	BookOpen,
	CheckCircle,
	Copy,
	Download,
	Plus,
	Trash2,
} from "lucide-react";
import { formatDate } from "../../utils/api";
import { buildScrapeConfig } from "../../utils/prometheusConfig";

const METRICS = [
	["patchhaven_host_pending_updates", "Pending updates, security included"],
	["patchhaven_host_pending_security_updates", "Pending security updates"],
	["patchhaven_host_reboot_required", "1 if the host needs a restart"],
	["patchhaven_host_disk_used_ratio", "Used share per volume, 0 to 1"],
	["patchhaven_host_disk_free_bytes", "Free space per volume"],
	["patchhaven_host_reporting", "0 if the host stopped reporting"],
];

const PrometheusTab = ({
	tokens,
	loading,
	server_url,
	copy_success,
	onCopy,
	onCreate,
	onToggle,
	onDelete,
}) => {
	const keys = tokens.filter(
		(token) => token.metadata?.integration_type === "prometheus",
	);
	const scrape_config = buildScrapeConfig(server_url);

	return (
		<div className="space-y-6">
			<div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
				<div className="flex items-center gap-3 flex-1 min-w-0">
					<div className="w-10 h-10 bg-primary-100 dark:bg-primary-900 rounded-lg flex items-center justify-center flex-shrink-0">
						<Activity className="h-5 w-5 text-primary-600 dark:text-primary-400" />
					</div>
					<div className="min-w-0">
						<h3 className="text-base md:text-lg font-semibold text-secondary-900 dark:text-white">
							Prometheus and Grafana
						</h3>
						<p className="text-xs md:text-sm text-secondary-600 dark:text-white">
							Read pending updates, needed restarts and disk space per host
						</p>
					</div>
				</div>
				<button
					type="button"
					onClick={onCreate}
					className="btn-primary flex items-center gap-2 w-full sm:w-auto justify-center sm:justify-start"
				>
					<Plus className="h-4 w-4" />
					New API Key
				</button>
			</div>

			{loading ? (
				<div className="text-center py-8">
					<div className="inline-block animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600" />
				</div>
			) : keys.length === 0 ? (
				<div className="text-center py-8 text-secondary-600 dark:text-white">
					<p>No Prometheus API keys created yet.</p>
					<p className="text-sm mt-2">
						Create an API key so that Prometheus can read the metrics.
					</p>
				</div>
			) : (
				<div className="space-y-3">
					{keys.map((token) => (
						<div
							key={token.id}
							className="border border-secondary-200 dark:border-secondary-600 rounded-lg p-3 md:p-4 flex flex-col sm:flex-row justify-between items-start gap-3"
						>
							<div className="flex-1 min-w-0">
								<div className="flex items-center gap-2 flex-wrap">
									<h4 className="text-sm md:text-base font-medium text-secondary-900 dark:text-white truncate">
										{token.token_name}
									</h4>
									<span
										className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${
											token.is_active
												? "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200"
												: "bg-secondary-100 text-secondary-800 dark:bg-secondary-700 dark:text-secondary-200"
										}`}
									>
										{token.is_active ? "Active" : "Inactive"}
									</span>
								</div>
								<div className="mt-2 space-y-1 text-xs md:text-sm text-secondary-600 dark:text-white">
									<div className="flex items-center gap-2">
										<span className="font-mono text-xs bg-secondary-100 dark:bg-secondary-700 px-2 py-1 rounded break-all">
											{token.token_key}
										</span>
										<button
											type="button"
											title="Copy key"
											onClick={() => onCopy(token.token_key, `key-${token.id}`)}
											className="text-primary-600 hover:text-primary-700 dark:text-primary-400 flex-shrink-0"
										>
											{copy_success[`key-${token.id}`] ? (
												<CheckCircle className="h-4 w-4" />
											) : (
												<Copy className="h-4 w-4" />
											)}
										</button>
									</div>
									<p>Created: {formatDate(token.created_at)}</p>
									{token.last_used_at && (
										<p>Last Used: {formatDate(token.last_used_at)}</p>
									)}
									{token.expires_at && (
										<p>
											Expires: {formatDate(token.expires_at)}
											{new Date(token.expires_at) < new Date() && (
												<span className="ml-2 text-red-600 dark:text-red-400">
													(Expired)
												</span>
											)}
										</p>
									)}
								</div>
							</div>
							<div className="flex items-center gap-2">
								<button
									type="button"
									onClick={() => onToggle(token.id, token.is_active)}
									className={`px-3 py-1 text-xs md:text-sm rounded ${
										token.is_active
											? "bg-secondary-100 text-secondary-700 hover:bg-secondary-200 dark:bg-secondary-700 dark:text-white"
											: "bg-green-100 text-green-700 hover:bg-green-200 dark:bg-green-900 dark:text-green-300"
									}`}
								>
									{token.is_active ? "Disable" : "Enable"}
								</button>
								<button
									type="button"
									title="Delete key"
									onClick={() => onDelete(token.id, token.token_name)}
									className="text-red-600 hover:text-red-800 dark:text-red-400 p-2"
								>
									<Trash2 className="h-4 w-4" />
								</button>
							</div>
						</div>
					))}
				</div>
			)}

			<div className="bg-primary-50 dark:bg-primary-900/20 border border-primary-200 dark:border-primary-800 rounded-lg p-4 md:p-6 space-y-4 text-sm text-primary-800 dark:text-primary-300">
				<div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
					<h3 className="text-base md:text-lg font-semibold text-primary-900 dark:text-primary-200">
						How to Set Up
					</h3>
					<div className="flex flex-col sm:flex-row gap-2 w-full sm:w-auto">
						<a
							href="/grafana/patchhaven-dashboard.json"
							download="patchhaven-dashboard.json"
							className="btn-primary flex items-center gap-2 justify-center"
						>
							<Download className="h-4 w-4" />
							Grafana dashboard
						</a>
						<a
							href="https://github.com/vmhomelab/Patchhaven/blob/main/docs/api-integrations-guide.md#prometheus-and-grafana"
							target="_blank"
							rel="noopener noreferrer"
							className="btn-outline flex items-center gap-2 justify-center"
						>
							<BookOpen className="h-4 w-4" />
							Documentation
						</a>
					</div>
				</div>
				<ol className="list-decimal list-inside space-y-2">
					<li>Create an API key and copy the key and the secret</li>
					<li>
						Add this job to{" "}
						<code className="bg-primary-100 dark:bg-primary-900/40 px-1 py-0.5 rounded text-xs">
							prometheus.yml
						</code>{" "}
						and reload Prometheus
					</li>
					<li>
						Download the dashboard and import it in Grafana under Dashboards,
						New, Import
					</li>
				</ol>
				<pre className="p-3 bg-primary-100 dark:bg-primary-900/40 rounded border border-primary-200 dark:border-primary-700 text-xs overflow-x-auto font-mono">
					{scrape_config}
				</pre>
				<div>
					<h4 className="font-semibold text-primary-900 dark:text-primary-200 mb-2">
						Most used metrics
					</h4>
					<dl className="grid grid-cols-1 md:grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
						{METRICS.map(([name, meaning]) => (
							<div key={name} className="contents">
								<dt className="font-mono break-all">{name}</dt>
								<dd className="mb-1 md:mb-0">{meaning}</dd>
							</div>
						))}
					</dl>
				</div>
			</div>
		</div>
	);
};

export default PrometheusTab;
