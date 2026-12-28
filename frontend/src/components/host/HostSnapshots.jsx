import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import { formatDate, formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";
import RollbackModal from "./RollbackModal";
import RollbackStatus, { isRollbackActive } from "./RollbackStatus";

const OWN_STATUS = {
	creating: "Being created",
	deleting: "Being deleted",
};

const LINK = "text-primary-600 dark:text-primary-400 hover:underline";
const HEAD = ["Snapshot", "Taken", "Taken by", "Deletion"];

const deletion = ({ own, expires_at }) => {
	if (own) {
		return OWN_STATUS[own.status] ?? `After ${formatDate(own.delete_after)}`;
	}
	return expires_at
		? `By the provider on ${formatDate(expires_at)}`
		: "Not automatically";
};

// The snapshots of the VM a host runs in, asked from the hypervisor or provider.
const HostSnapshots = ({ hostId, hostName }) => {
	const { canManageHosts, canManagePatching } = useAuth();
	const [chosen, setChosen] = useState(null);
	const { data, isLoading, error } = useQuery({
		queryKey: ["patching-snapshots", "host", hostId],
		queryFn: () => patchingAPI.getHostSnapshots(hostId),
		staleTime: 30 * 1000,
		refetchInterval: (query) =>
			isRollbackActive(query.state.data?.rollback) ? 5000 : false,
		retry: false,
	});

	if (isLoading) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-400">
				Loading snapshots...
			</p>
		);
	}
	if (error) {
		return (
			<p className="text-sm text-danger-600 dark:text-danger-400">
				{formatError(error)}
			</p>
		);
	}
	const { vm, snapshots, problem, rollback } = data;
	const canRollBack = vm && canManageHosts() && canManagePatching();
	return (
		<div className="space-y-4">
			{vm ? (
				<p className="text-sm text-secondary-600 dark:text-secondary-300">
					This host runs in the VM{" "}
					<strong>
						{vm.name} ({vm.ref})
					</strong>{" "}
					on {vm.hypervisor_name}.
				</p>
			) : (
				<p
					role="status"
					className="rounded-lg bg-warning-50 dark:bg-warning-900/30 border border-warning-200 dark:border-warning-600 p-3 text-sm text-warning-800 dark:text-warning-200"
				>
					This host is not assigned to a VM, so its snapshots are not known.
					Search for the VM or choose it under{" "}
					<Link to="/patching?tab=snapshots" className="underline">
						Patching, Snapshots
					</Link>
					.
				</p>
			)}
			{rollback && <RollbackStatus rollback={rollback} />}
			{problem && (
				<p
					role="alert"
					className="text-sm text-danger-600 dark:text-danger-400 break-words"
				>
					The snapshots could not be loaded: {problem}.
					{snapshots.length > 0 &&
						" Only those taken by Patchhaven are listed."}
				</p>
			)}
			{vm && !problem && snapshots.length === 0 && (
				<p className="text-sm text-secondary-500 dark:text-secondary-400">
					This VM has no snapshots.
				</p>
			)}
			{snapshots.length > 0 && (
				<div className="overflow-x-auto">
					<table className="min-w-full text-sm text-secondary-900 dark:text-white">
						<thead>
							<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
								{HEAD.map((label) => (
									<th key={label} className="py-2 pr-4 font-medium">
										{label}
									</th>
								))}
								{canRollBack && (
									<th className="py-2">
										<span className="sr-only">Actions</span>
									</th>
								)}
							</tr>
						</thead>
						<tbody className="divide-y divide-secondary-200 dark:divide-secondary-600">
							{snapshots.map((s) => (
								<tr key={s.id || s.name} className="align-top">
									<td className="py-2 pr-4 max-w-md break-words">
										{s.name}
										{s.description && !s.own && (
											<span className="block text-xs text-secondary-500 dark:text-secondary-400">
												{s.description}
											</span>
										)}
										{s.hypervisor_name !== vm?.hypervisor_name && (
											<span className="block text-xs text-secondary-500 dark:text-secondary-400">
												{s.hypervisor_name}
											</span>
										)}
										{s.own?.error_message && (
											<span className="block text-danger-600 dark:text-danger-400">
												{s.own.error_message}
											</span>
										)}
									</td>
									<td className="py-2 pr-4 whitespace-nowrap">
										{s.created_at ? formatDate(s.created_at) : "Unknown"}
									</td>
									<td className="py-2 pr-4">
										{s.own ? "Patchhaven" : "Someone else"}
										{s.own?.patch_run_id && (
											<Link
												to={`/patching/runs/${s.own.patch_run_id}`}
												className={`block text-xs ${LINK}`}
											>
												View patch run
											</Link>
										)}
									</td>
									<td className="py-2 pr-4">{deletion(s)}</td>
									{canRollBack && (
										<td className="py-2 text-right">
											{s.listed && (
												<button
													type="button"
													className="btn-outline text-xs whitespace-nowrap"
													disabled={
														isRollbackActive(rollback) ||
														s.own?.status === "deleting"
													}
													onClick={() => setChosen(s)}
												>
													Roll back
												</button>
											)}
										</td>
									)}
								</tr>
							))}
						</tbody>
					</table>
				</div>
			)}
			{chosen && vm && (
				<RollbackModal
					hostId={hostId}
					hostName={hostName}
					vm={vm}
					snapshot={chosen}
					onClose={() => setChosen(null)}
				/>
			)}
		</div>
	);
};

export default HostSnapshots;
