import { useQuery } from "@tanstack/react-query";
import { useAuth } from "../../contexts/AuthContext";
import { dockerAPI } from "../../utils/api";
import { isUpdatable, RemoveOldImageCheck } from "../docker/UpdateContainer";
import { Check } from "./ScheduleTimeFields";

export const NO_CONTAINERS = { update: false, removeOld: true };

export const containersBody = ({ update, removeOld }) =>
	update ? { update_containers: true, remove_old_images: removeOld } : {};

const UpdateOptions = ({ value, onChange }) => (
	<>
		<RemoveOldImageCheck
			checked={value.removeOld}
			onChange={(removeOld) => onChange({ ...value, removeOld })}
		/>
		<p className="text-xs text-secondary-500 dark:text-secondary-400">
			Each container is unavailable for a short time. If a new one does not come
			up, its previous version is restored. Changes a new version already made
			to your data are not undone, so back up databases first.
		</p>
	</>
);

// Lets a schedule update the containers of its hosts, whatever updates are known today.
export const ScheduleContainerFields = ({ value, onChange }) => {
	const { canManageDocker } = useAuth();
	return (
		<div className="space-y-3">
			<Check
				label="Update the containers too"
				hint={
					canManageDocker()
						? "After patching has succeeded, or when no packages were pending, every container on the hosts with a known update is updated. If patching fails, the containers stay as they are."
						: "Needs the permission to manage Docker."
				}
				checked={value.update}
				disabled={!canManageDocker() && !value.update}
				onChange={(e) => onChange({ ...value, update: e.target.checked })}
			/>
			{value.update && (
				<div className="pl-6 space-y-3">
					<UpdateOptions value={value} onChange={onChange} />
				</div>
			)}
		</div>
	);
};

// Chooses whether the containers of the hosts are updated after patching. It is hidden while
// no update is known for any of them.
const ContainerFields = ({ hostIds, value, onChange, disabled = false }) => {
	const { canManageDocker } = useAuth();
	const { data } = useQuery({
		queryKey: ["docker", "containers", "all"],
		queryFn: () => dockerAPI.getAllContainers(),
		enabled: canManageDocker(),
	});
	const updatable = (data?.containers || []).filter(
		(c) => hostIds.includes(c.host_id) && isUpdatable(c),
	);
	if (!canManageDocker() || (updatable.length === 0 && !value.update)) {
		return null;
	}

	return (
		<fieldset disabled={disabled} className="space-y-3">
			<Check
				label={`Update the containers too (${updatable.length})`}
				hint="After patching has succeeded, every container on the host with a known update is updated. If patching fails, the containers stay as they are."
				checked={value.update}
				onChange={(e) => onChange({ ...value, update: e.target.checked })}
			/>
			{value.update && (
				<div className="pl-6 space-y-3">
					{updatable.length > 0 && (
						<p className="text-sm text-secondary-700 dark:text-secondary-200 break-words">
							{updatable
								.map((c) => c.name)
								.sort((x, y) => x.localeCompare(y))
								.join(", ")}
						</p>
					)}
					<UpdateOptions value={value} onChange={onChange} />
				</div>
			)}
		</fieldset>
	);
};

export default ContainerFields;
