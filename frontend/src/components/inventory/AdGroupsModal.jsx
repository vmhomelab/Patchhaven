import {
	keepPreviousData,
	useMutation,
	useQuery,
	useQueryClient,
} from "@tanstack/react-query";
import { AlertTriangle, RefreshCw, X } from "lucide-react";
import { useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import { activeDirectoryAPI, formatError } from "../../utils/api";
import ModalPortal from "../ui/ModalPortal";
import { selectClass } from "./ListControls";

const names = (hosts) => hosts.map((h) => h.name).join(", ");

const groupNote = (group) => {
	if (group.deleted) return "Deleted by you. Saving creates it again.";
	if (group.hosts.length === 0) {
		return group.group_id ? "No hosts" : "Created with its first host";
	}
	if (!group.group_id) return "New";
	return group.new_hosts > 0 ? `${group.new_hosts} new` : "";
};

const Preview = ({ plan }) => {
	if (plan.groups.length === 0) {
		return (
			<p className="text-sm text-warning-700 dark:text-warning-300">
				There are no organizational units below this one, so no groups come from
				it.
			</p>
		);
	}
	return (
		<div className="space-y-3 text-sm text-secondary-700 dark:text-secondary-200">
			<div className="max-h-72 overflow-y-auto border border-secondary-200 dark:border-secondary-600 rounded-md">
				<table className="min-w-full divide-y divide-secondary-200 dark:divide-secondary-600">
					<thead className="bg-secondary-50 dark:bg-secondary-700 text-left text-xs text-secondary-500 dark:text-white">
						<tr>
							<th className="px-3 py-2 font-medium">Host group</th>
							<th className="px-3 py-2 font-medium">Hosts</th>
							<th className="px-3 py-2 font-medium">Status</th>
						</tr>
					</thead>
					<tbody className="divide-y divide-secondary-200 dark:divide-secondary-600">
						{plan.groups.map((group) => (
							<tr key={group.ou_id} className="align-top">
								<td className="px-3 py-2 font-medium text-secondary-900 dark:text-white">
									{group.name}
								</td>
								<td className="px-3 py-2 break-words">
									{names(group.hosts) || "-"}
								</td>
								<td className="px-3 py-2 text-xs">{groupNote(group)}</td>
							</tr>
						))}
					</tbody>
				</table>
			</div>
			{plan.outside.length > 0 && (
				<p>
					<strong>Without a group</strong>, because they are directly in the
					chosen unit: {names(plan.outside)}
				</p>
			)}
			{plan.moved.length > 0 && (
				<div>
					<p>
						<strong>Moved in the domain.</strong> These hosts stay in their
						group:
					</p>
					<ul className="list-disc pl-5">
						{plan.moved.map((host) => (
							<li key={host.id}>
								{host.name}: in the group {host.group}, now in {host.ou}
							</li>
						))}
					</ul>
				</div>
			)}
		</div>
	);
};

/** Chooses the organizational unit whose sub-units become host groups. */
const AdGroupsModal = ({ onClose }) => {
	const toast = useToast();
	const queryClient = useQueryClient();
	const [chosen, setChosen] = useState(null);
	const { data, isLoading, isPlaceholderData, error } = useQuery({
		queryKey: ["inventory", "ad", "groups", chosen ?? ""],
		queryFn: () => activeDirectoryAPI.groups(chosen ?? "").then((r) => r.data),
		placeholderData: keepPreviousData,
	});
	const save = useMutation({
		mutationFn: (ouId) => activeDirectoryAPI.setGroups(ouId),
		onSuccess: (_, ouId) => {
			toast.success(
				ouId
					? "The host groups are up to date"
					: "Turned off. The groups stay as they are.",
			);
			queryClient.invalidateQueries({ queryKey: ["inventory", "ad"] });
			queryClient.invalidateQueries({ queryKey: ["hostGroups"] });
			onClose();
		},
		onError: (err) => toast.error(formatError(err)),
	});
	const ous = data?.ous ?? [];
	const current = ous.some((ou) => ou.id === data?.ou_id) ? data.ou_id : "";
	const ouId = chosen ?? current;

	return (
		<ModalPortal>
			<div className="fixed inset-0 z-[120] flex items-center justify-center p-4 bg-black/50">
				<div
					role="dialog"
					aria-modal="true"
					aria-labelledby="ad-groups-title"
					className="bg-white dark:bg-secondary-800 rounded-lg shadow-xl max-w-2xl w-full max-h-[90vh] overflow-y-auto"
				>
					<div className="flex items-center justify-between p-4 border-b border-secondary-200 dark:border-secondary-600">
						<h3
							id="ad-groups-title"
							className="text-lg font-semibold text-secondary-900 dark:text-white"
						>
							Host groups from Active Directory
						</h3>
						<button
							type="button"
							onClick={onClose}
							aria-label="Close"
							className="p-1 rounded text-secondary-600 dark:text-white hover:bg-secondary-100 dark:hover:bg-secondary-700"
						>
							<X className="h-5 w-5" />
						</button>
					</div>
					<div className="p-4 space-y-4">
						<p className="text-sm text-secondary-600 dark:text-secondary-300">
							Each organizational unit below the chosen one becomes a host
							group. Nothing changes in the domain, in your other groups, or in
							the groups you gave a host yourself.
						</p>
						{isLoading ? (
							<RefreshCw className="h-8 w-8 animate-spin text-primary-600 mx-auto my-8" />
						) : error ? (
							<p className="flex items-center gap-2 text-sm text-danger-700 dark:text-danger-300">
								<AlertTriangle className="h-5 w-5" />
								{formatError(error)}
							</p>
						) : ous.length === 0 ? (
							<p className="text-sm text-warning-700 dark:text-warning-300">
								No organizational units are known yet. Close this window and use
								"Read the domain now".
							</p>
						) : (
							<>
								<label className="block text-sm font-medium text-secondary-700 dark:text-white">
									Create groups from the units below
									<select
										value={ouId}
										onChange={(e) => setChosen(e.target.value)}
										className={`${selectClass} mt-1`}
									>
										<option value="" disabled>
											Choose an organizational unit
										</option>
										{ous.map((ou) => (
											<option key={ou.id} value={ou.id}>
												{ou.path.join(" / ")}
											</option>
										))}
									</select>
								</label>
								{ouId && data.plan && !isPlaceholderData && (
									<Preview plan={data.plan} />
								)}
							</>
						)}
						<div className="flex flex-wrap justify-end gap-3">
							{data?.ou_id && (
								<button
									type="button"
									onClick={() => save.mutate("")}
									disabled={save.isPending}
									className="btn-outline mr-auto"
									title="No more groups and hosts are added. Existing groups stay."
								>
									Turn off
								</button>
							)}
							<button type="button" onClick={onClose} className="btn-outline">
								Cancel
							</button>
							<button
								type="button"
								onClick={() => save.mutate(ouId)}
								disabled={
									!ouId ||
									isPlaceholderData ||
									!data?.plan?.groups.length ||
									save.isPending
								}
								className="btn-primary"
							>
								{save.isPending ? "Saving..." : "Save"}
							</button>
						</div>
					</div>
				</div>
			</div>
		</ModalPortal>
	);
};

export default AdGroupsModal;
