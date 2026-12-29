import {
	keepPreviousData,
	useMutation,
	useQuery,
	useQueryClient,
} from "@tanstack/react-query";
import {
	AlertTriangle,
	Edit,
	FolderTree,
	Plus,
	RefreshCw,
	Trash2,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import { useConfirm } from "../../contexts/ConfirmContext";
import { useToast } from "../../contexts/ToastContext";
import {
	activeDirectoryAPI,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { LogonHint } from "../host/ActiveDirectoryInfo";
import AdConnectionModal from "./AdConnectionModal";
import AdGroupsModal from "./AdGroupsModal";
import ExportButton from "./ExportButton";
import {
	Pager,
	SearchBox,
	SortableHead,
	selectClass,
	useListControls,
} from "./ListControls";

// Keys match adSortKeys in the backend's handler/active_directory.go.
const COLUMNS = [
	{ key: "name", label: "Computer" },
	{ key: "os", label: "Operating system" },
	{ key: "ou", label: "Organizational unit" },
	{ key: null, label: "Description" },
	{ key: null, label: "Managed by" },
	{ key: "lastLogon", label: "Last sign-in" },
];

const Hosts = ({ computer }) => {
	if (computer.hosts.length === 0) return null;
	return (
		<div className="text-xs text-secondary-500 dark:text-secondary-300">
			{computer.linked ? "Host: " : "Not clear which host: "}
			{computer.hosts.map((host, i) => (
				<span key={host.id}>
					{i > 0 && ", "}
					<Link
						to={`/inventory/hosts/${host.id}`}
						className="text-primary-600 dark:text-primary-400 hover:underline"
					>
						{host.name}
					</Link>
				</span>
			))}
		</div>
	);
};

const Computers = ({ status }) => {
	const [show, setShow] = useState("missing");
	const [kind, setKind] = useState("");
	const [inactive, setInactive] = useState(false);
	const controls = useListControls();
	const { search, sort, page, setPage, pageSize } = controls;
	const filters = {
		...(search && { search }),
		...(kind && { kind }),
		...(show === "all" && { all: true }),
		...(inactive && { inactive: true }),
		sort: sort.key,
		dir: sort.dir,
	};
	const filterSignature = JSON.stringify([filters, pageSize]);

	// biome-ignore lint/correctness/useExhaustiveDependencies: a new filter starts at the first page
	useEffect(() => {
		setPage(1);
	}, [filterSignature]);

	const { data, isLoading, error } = useQuery({
		queryKey: ["inventory", "ad", "computers", filters, page, pageSize],
		queryFn: () =>
			activeDirectoryAPI
				.computers({ ...filters, page, limit: pageSize })
				.then((r) => r.data),
		placeholderData: keepPreviousData,
	});
	const computers = data?.items || [];
	const total = data?.total || 0;
	const totalPages = Math.max(1, Math.ceil(total / pageSize));
	useEffect(() => {
		if (data && page > totalPages) setPage(totalPages);
	}, [data, page, totalPages, setPage]);

	const isFiltered = Boolean(search || kind || show === "all");

	return (
		<div className="card flex-1 flex flex-col md:overflow-hidden min-h-0">
			<div className="p-4 flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-4">
				<SearchBox
					value={controls.searchTerm}
					onChange={controls.setSearchTerm}
					label="Search the computers"
					placeholder="Search name, unit, description, person..."
				/>
				<div className="sm:w-48">
					<select
						value={show}
						onChange={(e) => setShow(e.target.value)}
						aria-label="Computers to show"
						className={selectClass}
					>
						<option value="missing">Without agent</option>
						<option value="all">All computers</option>
					</select>
				</div>
				<div className="sm:w-48">
					<select
						value={kind}
						onChange={(e) => setKind(e.target.value)}
						aria-label="Operating system"
						className={selectClass}
					>
						<option value="">All Systems</option>
						<option value="server">Windows Server</option>
						<option value="client">Windows clients</option>
						<option value="other">Other</option>
					</select>
				</div>
				<label
					className="flex items-center gap-2 text-sm text-secondary-700 dark:text-white"
					title="Disabled accounts, and computers that have not signed in to the domain for 90 days"
				>
					<input
						type="checkbox"
						checked={inactive}
						onChange={(e) => setInactive(e.target.checked)}
						className="rounded border-secondary-300 text-primary-600 focus:ring-primary-500"
					/>
					Show inactive accounts
				</label>
				<ExportButton
					onExport={() => activeDirectoryAPI.exportCsv(filters)}
					disabled={total === 0}
				/>
			</div>
			<div className="flex-1 px-4 pb-4 min-h-0 overflow-x-auto">
				{isLoading ? (
					<RefreshCw className="h-8 w-8 animate-spin text-primary-600 mx-auto my-12" />
				) : error ? (
					<div className="flex items-center gap-2 text-danger-700 dark:text-danger-300 py-8 justify-center">
						<AlertTriangle className="h-5 w-5" />
						{formatError(error)}
					</div>
				) : computers.length === 0 ? (
					<p className="text-center py-8 text-secondary-500 dark:text-white">
						{isFiltered || status.computers === 0
							? "No computer matches your filters"
							: "Every active computer has an agent"}
					</p>
				) : (
					<table className="min-w-full divide-y divide-secondary-200 dark:divide-secondary-600">
						<SortableHead
							columns={COLUMNS}
							sort={sort}
							onSort={controls.toggleSort}
						/>
						<tbody className="bg-white dark:bg-secondary-800 divide-y divide-secondary-200 dark:divide-secondary-600 text-sm text-secondary-900 dark:text-white">
							{computers.map((c) => (
								<tr key={c.id} className="align-top">
									<td className="px-3 py-2">
										<span className="font-medium" title={c.dns_name}>
											{c.name}
										</span>
										{!c.enabled && (
											<span className="ml-2 text-xs text-secondary-500 dark:text-secondary-300">
												disabled
											</span>
										)}
										<Hosts computer={c} />
									</td>
									<td className="px-3 py-2">{c.os || "Unknown"}</td>
									<td className="px-3 py-2">{c.ou || "-"}</td>
									<td className="px-3 py-2 max-w-[18rem] break-words">
										{c.description || "-"}
									</td>
									<td className="px-3 py-2">{c.managed_by || "-"}</td>
									<td className="px-3 py-2 whitespace-nowrap">
										{c.last_logon_at
											? formatRelativeTime(c.last_logon_at)
											: "Never"}
									</td>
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
				onPageSizeChange={controls.setPageSize}
			/>
		</div>
	);
};

const Tile = ({ label, value, warn }) => (
	<div className="card p-4">
		<p className="text-sm text-secondary-500 dark:text-white">{label}</p>
		<p
			className={`text-xl font-semibold ${warn ? "text-warning-600 dark:text-warning-400" : "text-secondary-900 dark:text-white"}`}
		>
			{value}
		</p>
	</div>
);

/** Says which organizational unit the host groups come from. */
const HostGroups = ({ canEdit }) => {
	const [editing, setEditing] = useState(false);
	const { data } = useQuery({
		queryKey: ["inventory", "ad", "groups", ""],
		queryFn: () => activeDirectoryAPI.groups().then((r) => r.data),
	});
	if (!data || (!data.ou_id && !canEdit)) return null;
	const ou = data.ous.find((o) => o.id === data.ou_id);
	const made = data.plan?.groups.filter((g) => g.group_id).length ?? 0;
	const moved = data.plan?.moved.length ?? 0;
	return (
		<div className="card p-3 mb-4 flex flex-wrap items-center justify-between gap-3 text-sm">
			<p className="flex items-center gap-2 text-secondary-700 dark:text-secondary-200">
				<FolderTree className="h-5 w-5 flex-shrink-0 text-secondary-400" />
				<span>
					{!data.ou_id ? (
						"Patchhaven can create host groups from your organizational units."
					) : !ou ? (
						<span className="text-warning-700 dark:text-warning-300">
							The organizational unit for the host groups was not found the last
							time the domain was read. The groups stay as they are.
						</span>
					) : (
						<>
							Host groups from <strong>{ou.path.join(" / ")}</strong>: {made}
							{moved > 0 &&
								`. ${moved} ${moved === 1 ? "host has" : "hosts have"} moved in the domain`}
						</>
					)}
				</span>
			</p>
			{canEdit && (
				<button
					type="button"
					onClick={() => setEditing(true)}
					className="btn-outline text-sm"
				>
					{data.ou_id ? "Edit host groups" : "Set up host groups"}
				</button>
			)}
			{editing && <AdGroupsModal onClose={() => setEditing(false)} />}
		</div>
	);
};

/** Compares the computer accounts of a domain with the hosts. */
const ActiveDirectory = () => {
	const queryClient = useQueryClient();
	const toast = useToast();
	const confirm = useConfirm();
	const { canManageSettings, canManageHosts } = useAuth();
	const [editing, setEditing] = useState(false);
	const { data, isLoading, error } = useQuery({
		queryKey: ["inventory", "ad", "status"],
		queryFn: () => activeDirectoryAPI.status().then((r) => r.data),
	});
	const reload = () => {
		queryClient.invalidateQueries({ queryKey: ["inventory", "ad"] });
		queryClient.invalidateQueries({ queryKey: ["hostGroups"] });
	};
	const onError = (err) => toast.error(formatError(err));
	const read = useMutation({
		mutationFn: activeDirectoryAPI.refresh,
		onSuccess: () => toast.success("The domain was read"),
		onError,
		onSettled: reload,
	});
	const remove = useMutation({
		mutationFn: activeDirectoryAPI.deleteConnection,
		onSuccess: () => toast.success("Connection deleted"),
		onError,
		onSettled: reload,
	});
	const askDelete = async () => {
		const ok = await confirm({
			title: "Delete connection",
			message:
				"Delete the connection to Active Directory? Patchhaven forgets the computer accounts and which of them you chose by hand. Host groups that came from it stay. Nothing changes in the domain.",
			confirmLabel: "Delete connection",
		});
		if (ok) remove.mutate();
	};

	if (isLoading) {
		return (
			<RefreshCw className="h-8 w-8 animate-spin text-primary-600 mx-auto my-12" />
		);
	}
	if (error) {
		return (
			<div className="card p-8 flex items-center gap-2 text-danger-700 dark:text-danger-300 justify-center">
				<AlertTriangle className="h-5 w-5" />
				{formatError(error)}
			</div>
		);
	}

	const modal = editing && (
		<AdConnectionModal
			connection={data.connection}
			onClose={(saved) => {
				setEditing(false);
				if (saved) reload();
			}}
		/>
	);
	if (!data.connected) {
		return (
			<div className="card p-8 text-center space-y-4">
				<p className="text-sm text-secondary-600 dark:text-secondary-300 max-w-xl mx-auto">
					Connect your domain to see which computers have no agent, and to show
					the organizational unit, description, manager and last sign-in of each
					host. Patchhaven only reads the domain.
				</p>
				{canManageSettings() ? (
					<button
						type="button"
						onClick={() => setEditing(true)}
						className="btn-primary inline-flex items-center gap-2"
					>
						<Plus className="h-4 w-4" />
						Connect Active Directory
					</button>
				) : (
					<p className="text-sm text-secondary-500 dark:text-secondary-400">
						This needs the permission to manage settings.
					</p>
				)}
				{modal}
			</div>
		);
	}

	return (
		<>
			<div className="flex flex-wrap items-center justify-between gap-3 mb-4">
				<p className="text-sm text-secondary-600 dark:text-secondary-300">
					{data.connection && `${data.connection.host}, `}
					{data.last_success_at &&
						`read ${formatRelativeTime(data.last_success_at)}`}
				</p>
				<div className="flex flex-wrap items-center gap-2">
					<ExportButton
						label="Export all computers"
						title="Download every computer account, with and without agent, including inactive ones"
						onExport={() =>
							activeDirectoryAPI.exportCsv({ all: true, inactive: true })
						}
						disabled={data.computers === 0}
					/>
					{canManageHosts() && (
						<button
							type="button"
							onClick={() => read.mutate()}
							disabled={read.isPending}
							className="btn-outline flex items-center gap-2 text-sm"
						>
							<RefreshCw
								className={`h-4 w-4 ${read.isPending ? "animate-spin" : ""}`}
							/>
							{read.isPending ? "Reading..." : "Read the domain now"}
						</button>
					)}
					{canManageSettings() && (
						<>
							<button
								type="button"
								onClick={() => setEditing(true)}
								aria-label="Edit connection"
								title="Edit connection"
								className="btn-outline p-2"
							>
								<Edit className="h-4 w-4" />
							</button>
							<button
								type="button"
								onClick={askDelete}
								aria-label="Delete connection"
								title="Delete connection"
								className="btn-outline p-2 text-danger-600 dark:text-danger-400"
							>
								<Trash2 className="h-4 w-4" />
							</button>
						</>
					)}
				</div>
			</div>
			{data.last_error && (
				<div
					role="status"
					className="card p-3 mb-4 flex items-start gap-2 text-sm text-warning-800 dark:text-warning-200"
				>
					<AlertTriangle className="h-5 w-5 flex-shrink-0" />
					<p className="break-words min-w-0">
						The domain could not be read, so the list may be out of date:{" "}
						{data.last_error}
					</p>
				</div>
			)}
			<div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
				<Tile
					label="Active, without agent"
					value={data.missing}
					warn={data.missing > 0}
				/>
				<Tile label="Inactive, without agent" value={data.missing_inactive} />
				<Tile label="Linked to a host" value={data.linked} />
				<Tile label="Computer accounts" value={data.computers} />
			</div>
			<HostGroups canEdit={canManageHosts()} />
			<Computers status={data} />
			<p className="mt-2 text-xs text-secondary-500 dark:text-secondary-400 flex items-center gap-1">
				Inactive means disabled, or no sign-in to the domain for 90 days.
				<LogonHint />
			</p>
			{modal}
		</>
	);
};

export default ActiveDirectory;
