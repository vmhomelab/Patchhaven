import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, ScrollText, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { auditLogAPI, formatDate, formatError } from "../../utils/api";
import {
	auditDetails,
	auditEventLabel,
	auditTarget,
} from "../../utils/auditLog";

const PAGE_SIZE = 50;
const SHOWN_DETAILS = 4;
const HOUR = 60 * 60 * 1000;
const PERIODS = [
	["", "Any time"],
	[24 * HOUR, "Last 24 hours"],
	[7 * 24 * HOUR, "Last 7 days"],
	[30 * 24 * HOUR, "Last 30 days"],
];
const NO_FILTERS = { search: "", user: "", event: "", period: "" };

const TH =
	"px-3 py-2 text-left text-xs font-medium text-secondary-500 dark:text-secondary-300 uppercase tracking-wider";
const TD =
	"px-3 py-2 text-sm text-secondary-900 dark:text-white break-words align-top";

const Details = ({ entry }) => {
	const [expanded, setExpanded] = useState(false);
	const lines = auditDetails(entry);
	const shown = expanded ? lines : lines.slice(0, SHOWN_DETAILS);
	return (
		<>
			<ul className="space-y-0.5">
				{shown.map(({ label, text }) => (
					<li key={label} className="break-words">
						<span className="text-secondary-500 dark:text-secondary-400">
							{label}:
						</span>{" "}
						{text}
					</li>
				))}
			</ul>
			{lines.length > SHOWN_DETAILS && (
				<button
					type="button"
					onClick={() => setExpanded(!expanded)}
					aria-expanded={expanded}
					className="text-primary-600 dark:text-primary-400 hover:underline"
				>
					{expanded ? "Show less" : `Show ${lines.length - SHOWN_DETAILS} more`}
				</button>
			)}
		</>
	);
};

const AuditLog = () => {
	const [filters, setFilters] = useState(NO_FILTERS);
	const [search, setSearch] = useState("");
	const [page, setPage] = useState(0);

	const setFilter = (name, value) => {
		setFilters((current) => ({ ...current, [name]: value }));
		setPage(0);
	};
	useEffect(() => {
		const timer = setTimeout(() => {
			setSearch(filters.search.trim());
		}, 300);
		return () => clearTimeout(timer);
	}, [filters.search]);

	const { data: options } = useQuery({
		queryKey: ["audit-logs", "filters"],
		queryFn: () => auditLogAPI.filters().then((res) => res.data),
	});
	const { user, event, period } = filters;
	const { data, isLoading, error } = useQuery({
		queryKey: ["audit-logs", "list", { search, user, event, period, page }],
		queryFn: () =>
			auditLogAPI
				.list({
					limit: PAGE_SIZE,
					offset: page * PAGE_SIZE,
					search: search || undefined,
					user: user || undefined,
					event: event || undefined,
					since: period
						? new Date(Date.now() - Number(period)).toISOString()
						: undefined,
				})
				.then((res) => res.data),
		placeholderData: keepPreviousData,
	});
	const entries = data?.entries || [];
	const total = data?.total || 0;
	const isFiltered = Object.values(filters).some(Boolean);
	const events = (options?.events || [])
		.map((id) => [id, auditEventLabel(id)])
		.sort((a, b) => a[1].localeCompare(b[1]));

	const select = (name, label, choices) => (
		<select
			aria-label={label}
			value={filters[name]}
			onChange={(e) => setFilter(name, e.target.value)}
			className="input w-full sm:w-48"
		>
			{choices.map(([value, text]) => (
				<option key={value} value={value}>
					{text}
				</option>
			))}
		</select>
	);

	return (
		<div className="space-y-4">
			<div>
				<h1 className="text-xl font-semibold text-secondary-900 dark:text-white">
					Audit Log
				</h1>
				<p className="mt-1 text-sm text-secondary-600 dark:text-secondary-400">
					Who changed what, newest first. Passwords, keys and other secrets are
					never shown here, only that they were changed.
				</p>
			</div>

			<div className="flex flex-wrap items-center gap-2">
				<div className="relative w-full sm:w-64">
					<Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-secondary-400" />
					<input
						type="search"
						aria-label="Search the audit log"
						placeholder="Search…"
						value={filters.search}
						onChange={(e) => setFilter("search", e.target.value)}
						className="input w-full pl-9"
					/>
				</div>
				{select("user", "User", [
					["", "All users"],
					...(options?.users || []).map((name) => [name, name]),
				])}
				{select("event", "Action", [["", "All actions"], ...events])}
				{select("period", "Period", PERIODS)}
				{isFiltered && (
					<button
						type="button"
						className="btn-outline"
						onClick={() => {
							setFilters(NO_FILTERS);
							setPage(0);
						}}
					>
						Reset
					</button>
				)}
			</div>

			{error && (
				<p className="text-sm text-danger-600 dark:text-danger-400">
					{formatError(error)}
				</p>
			)}
			{isLoading && (
				<p className="p-8 text-center text-secondary-500">Loading...</p>
			)}
			{!isLoading && !error && entries.length === 0 && (
				<div className="p-8 text-center text-secondary-500 dark:text-secondary-400">
					<ScrollText className="h-8 w-8 mx-auto mb-2" />
					{isFiltered
						? "No entries match these filters."
						: "No changes recorded yet."}
				</div>
			)}
			{entries.length > 0 && (
				<>
					<div className="overflow-x-auto">
						<table className="w-full min-w-[44rem] table-fixed divide-y divide-secondary-200 dark:divide-secondary-600">
							<thead className="bg-secondary-50 dark:bg-secondary-700">
								<tr>
									<th className={`${TH} w-[17%]`}>Time</th>
									<th className={`${TH} w-[15%]`}>User</th>
									<th className={`${TH} w-[20%]`}>Action</th>
									<th className={`${TH} w-[16%]`}>Target</th>
									<th className={TH}>Details</th>
								</tr>
							</thead>
							<tbody className="divide-y divide-secondary-200 dark:divide-secondary-600">
								{entries.map((entry) => (
									<tr key={entry.id}>
										<td className={TD}>{formatDate(entry.created_at)}</td>
										<td className={TD}>
											{entry.user_name ||
												(entry.user_id ? "Deleted user" : "Unknown")}
											{entry.ip_address && (
												<span className="block text-xs text-secondary-500 dark:text-secondary-400">
													{entry.ip_address}
												</span>
											)}
										</td>
										<td className={TD}>
											{auditEventLabel(entry.event)}
											{!entry.success && (
												<span className="badge-danger ml-2">Failed</span>
											)}
										</td>
										<td className={TD}>{auditTarget(entry) || "–"}</td>
										<td className={TD}>
											<Details entry={entry} />
										</td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
					<div className="flex items-center justify-between">
						<p className="text-sm text-secondary-500 dark:text-secondary-400">
							{page * PAGE_SIZE + 1} to {page * PAGE_SIZE + entries.length} of{" "}
							{total}
						</p>
						<div className="flex gap-2">
							<button
								type="button"
								aria-label="Newer entries"
								className="btn-outline p-1.5 disabled:opacity-50"
								disabled={page === 0}
								onClick={() => setPage(page - 1)}
							>
								<ChevronLeft className="h-4 w-4" />
							</button>
							<button
								type="button"
								aria-label="Older entries"
								className="btn-outline p-1.5 disabled:opacity-50"
								disabled={(page + 1) * PAGE_SIZE >= total}
								onClick={() => setPage(page + 1)}
							>
								<ChevronRight className="h-4 w-4" />
							</button>
						</div>
					</div>
				</>
			)}
		</div>
	);
};

export default AuditLog;
