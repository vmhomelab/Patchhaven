import { useMutation, useQueryClient } from "@tanstack/react-query";
import { History } from "lucide-react";
import { useState } from "react";
import { formatDate, formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";
import ModalPortal from "../ui/ModalPortal";

// Asks before the VM of a host is returned to a snapshot.
const RollbackModal = ({ hostId, hostName, vm, snapshot, onClose }) => {
	const queryClient = useQueryClient();
	const [start, setStart] = useState(true);
	const [typed, setTyped] = useState("");
	const rollBack = useMutation({
		mutationFn: () => patchingAPI.rollBackHost(hostId, snapshot.id, start),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["patching-snapshots"] });
			onClose();
		},
	});
	const submit = (e) => {
		e.preventDefault();
		rollBack.mutate();
	};

	return (
		<ModalPortal>
			<div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[120] p-4">
				<form
					onSubmit={submit}
					role="dialog"
					aria-modal="true"
					aria-labelledby="rollback-title"
					className="bg-white dark:bg-secondary-800 rounded-lg p-6 w-full max-w-lg max-h-full overflow-y-auto"
				>
					<div className="flex items-center gap-3 mb-4">
						<div className="w-10 h-10 bg-danger-100 dark:bg-danger-900 rounded-full flex items-center justify-center flex-shrink-0">
							<History className="h-5 w-5 text-danger-600 dark:text-danger-400" />
						</div>
						<h3
							id="rollback-title"
							className="text-lg font-semibold text-secondary-900 dark:text-white"
						>
							Roll back {hostName}?
						</h3>
					</div>
					<div className="space-y-3 text-sm text-secondary-700 dark:text-white mb-4">
						<p className="break-words">
							The VM{" "}
							<strong>
								{vm.name} ({vm.ref})
							</strong>{" "}
							is stopped and returned to the snapshot{" "}
							<strong>{snapshot.name}</strong>
							{snapshot.created_at && ` of ${formatDate(snapshot.created_at)}`}.
						</p>
						<p className="text-danger-600 dark:text-danger-400 font-medium">
							Everything the VM has written since then is lost, and this cannot
							be undone.
						</p>
						{vm.hypervisor_kind === "contabo" && (
							<p>Contabo also deletes all snapshots that are newer.</p>
						)}
						<p>
							The updates are gone as well, so the next patch run installs them
							again. If one of them caused the problem, exclude its package
							under Patching, Exclusions. Patch runs in progress on this host
							are ended.
						</p>
					</div>
					<label className="flex items-center gap-2 text-sm text-secondary-900 dark:text-white mb-4">
						<input
							type="checkbox"
							checked={start}
							onChange={(e) => setStart(e.target.checked)}
						/>
						Start the VM afterwards
					</label>
					<label
						htmlFor="rollback-confirm"
						className="block text-sm font-medium text-secondary-700 dark:text-white mb-1"
					>
						Type <strong>{hostName}</strong> to confirm
					</label>
					<input
						id="rollback-confirm"
						type="text"
						autoComplete="off"
						value={typed}
						onChange={(e) => setTyped(e.target.value)}
						className="input w-full"
					/>
					{rollBack.error && (
						<p
							role="alert"
							className="mt-3 text-sm text-danger-600 dark:text-danger-400 break-words"
						>
							{formatError(rollBack.error)}
						</p>
					)}
					<div className="flex justify-end gap-3 mt-6">
						<button
							type="button"
							onClick={onClose}
							className="btn-outline"
							disabled={rollBack.isPending}
						>
							Cancel
						</button>
						<button
							type="submit"
							className="btn-danger"
							disabled={typed.trim() !== hostName.trim() || rollBack.isPending}
						>
							{rollBack.isPending ? "Requesting..." : "Roll back"}
						</button>
					</div>
				</form>
			</div>
		</ModalPortal>
	);
};

export default RollbackModal;
