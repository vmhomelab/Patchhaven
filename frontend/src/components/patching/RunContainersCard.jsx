import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { hostCommandsAPI, isCommandActive } from "../../utils/hostCommandsApi";
import CommandHistory, { Section } from "../host/CommandHistory";

const TITLE = "Container updates after patching";
const POLL_MS = 3000;

const describe = (run) => {
	if (run.dry_run || run.status === "pending_approval") {
		return "The containers are updated after the run is approved and has succeeded.";
	}
	if (run.status === "completed") {
		return "No update was known for the containers on this host, or the results are no longer kept.";
	}
	if (["failed", "cancelled", "timed_out"].includes(run.status)) {
		return "The containers were not updated, because patching did not succeed.";
	}
	return "The containers are updated once patching has succeeded.";
};

// Shows the container updates that follow a patch run.
const RunContainersCard = ({ run }) => {
	const [openId, setOpenId] = useState(null);
	const completed = run.status === "completed" && !run.dry_run;
	const { data } = useQuery({
		queryKey: ["host-commands", run.host_id, "run", run.id],
		queryFn: () => hostCommandsAPI.listOfRun(run.id),
		enabled: Boolean(run.update_containers) && completed,
		refetchInterval: ({ state }) => {
			const commands = state.data?.commands || [];
			// The updates start a moment after the run has ended.
			const waiting = commands.length === 0 && state.dataUpdateCount < 4;
			return waiting || commands.some(isCommandActive) ? POLL_MS : false;
		},
	});
	if (!run.update_containers) return null;
	const commands = data?.commands || [];
	if (commands.length === 0) {
		if (completed && !data) return null;
		return (
			<Section title={TITLE}>
				<p className="text-sm text-secondary-700 dark:text-secondary-200">
					{describe(run)}
				</p>
			</Section>
		);
	}
	const done = commands.filter((c) => !isCommandActive(c)).length;
	return (
		<CommandHistory
			title={`${TITLE}: ${done} of ${commands.length} finished`}
			hostId={run.host_id}
			commands={commands}
			openId={openId}
			setOpenId={setOpenId}
		/>
	);
};

export default RunContainersCard;
