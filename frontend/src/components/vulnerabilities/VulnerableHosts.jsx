import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { AlertTriangle, RefreshCw, Server } from "lucide-react";
import { useEffect } from "react";
import { Link } from "react-router-dom";
import { formatError, vulnerabilitiesAPI } from "../../utils/api";
import { OSIcon } from "../../utils/osIcons.jsx";
import {
	Pager,
	SearchBox,
	SortableHead,
	useListControls,
} from "../inventory/ListControls";
import HostCheckNote from "./HostCheckNote";

// Keys match the backend's sort whitelist in store/vulnerabilities.go.
const COLUMNS = [
	{ key: "host", label: "Host" },
	{ key: "severity", label: "Critical" },
	{ key: null, label: "High" },
	{ key: null, label: "Medium" },
	{ key: null, label: "Low" },
	{ key: null, label: "Not rated" },
	{ key: "total", label: "Total" },
	{ key: "fixable", label: "Fix available" },
];
const COUNTS = [
	"critical",
	"high",
	"medium",
	"low",
	"unknown",
	"total",
	"fixable",
];

/** Every host with its number of open CVEs. */
const VulnerableHosts = () => {
	const {
		searchTerm,
		setSearchTerm,
		search,
		sort,
		toggleSort,
		page,
		setPage,
		pageSize,
		setPageSize,
	} = useListControls({ key: "severity", dir: "desc" });

	const filters = {
		...(search && { search }),
		sort: sort.key,
		dir: sort.dir,
	};
	const filterSignature = JSON.stringify([filters, pageSize]);

	// biome-ignore lint/correctness/useExhaustiveDependencies: a new filter starts at the first page
	useEffect(() => {
		setPage(1);
	}, [filterSignature]);

	const { data, isLoading, error } = useQuery({
		queryKey: ["vulnerabilities", "hosts", filters, page, pageSize],
		queryFn: () =>
			vulnerabilitiesAPI
				.hosts({ ...filters, page, limit: pageSize })
				.then((r) => r.data),
		placeholderData: keepPreviousData,
	});
	const hosts = data?.items || [];
	const total = data?.total || 0;

	return (
		<div className="card flex-1 flex flex-col md:overflow-hidden min-h-0">
			<div className="p-4">
				<SearchBox
					value={searchTerm}
					onChange={setSearchTerm}
					label="Search the hosts"
					placeholder="Search name or operating system..."
				/>
			</div>
			<div className="flex-1 px-4 pb-4 min-h-0 overflow-auto">
				{isLoading ? (
					<RefreshCw className="h-8 w-8 animate-spin text-primary-600 mx-auto my-12" />
				) : error ? (
					<div className="flex items-center gap-2 text-danger-700 dark:text-danger-300 py-8 justify-center">
						<AlertTriangle className="h-5 w-5" />
						{formatError(error)}
					</div>
				) : hosts.length === 0 ? (
					<div className="text-center py-8">
						<Server className="h-12 w-12 text-secondary-400 mx-auto mb-4" />
						<p className="text-secondary-500 dark:text-white">
							No host matches your search
						</p>
					</div>
				) : (
					<table className="min-w-full divide-y divide-secondary-200 dark:divide-secondary-600">
						<SortableHead columns={COLUMNS} sort={sort} onSort={toggleSort} />
						<tbody className="bg-white dark:bg-secondary-800 divide-y divide-secondary-200 dark:divide-secondary-600 text-sm text-secondary-900 dark:text-white">
							{hosts.map((h) => (
								<tr
									key={h.host_id}
									className="hover:bg-secondary-50 dark:hover:bg-secondary-700"
								>
									<td className="px-3 py-2">
										<Link
											to={`/hosts/${h.host_id}?tab=vulnerabilities`}
											className="inline-flex items-center gap-2 font-medium hover:text-primary-600 dark:hover:text-primary-400"
										>
											<OSIcon
												osType={h.os_type}
												className="h-4 w-4 flex-shrink-0"
											/>
											{h.host_name}
										</Link>
										{h.status === "ok" && <HostCheckNote host={h} />}
									</td>
									{h.status === "ok" ? (
										COUNTS.map((key) => (
											<td
												key={key}
												className={`px-3 py-2 ${key === "critical" && h.counts.critical > 0 ? "font-semibold text-danger-600 dark:text-danger-400" : ""}`}
											>
												{h.counts[key]}
											</td>
										))
									) : (
										<td colSpan={COUNTS.length} className="px-3 py-2">
											<HostCheckNote host={h} />
										</td>
									)}
								</tr>
							))}
						</tbody>
					</table>
				)}
			</div>
			<Pager
				page={page}
				pageSize={pageSize}
				total={total}
				onPageChange={setPage}
				onPageSizeChange={setPageSize}
			/>
		</div>
	);
};

export default VulnerableHosts;
