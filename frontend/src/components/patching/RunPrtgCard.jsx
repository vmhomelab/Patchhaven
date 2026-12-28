import { BellOff } from "lucide-react";
import { formatDate } from "../../utils/api";
import { Problem } from "./TabParts";

export const describePause = (pause) => {
	switch (pause.status) {
		case "active":
			return `Paused since ${formatDate(pause.created_at)}`;
		case "resumed":
			return `Paused from ${formatDate(pause.created_at)} to ${formatDate(pause.resumed_at)}`;
		case "expired":
			return `Paused until ${formatDate(pause.resumed_at)}`;
		case "skipped":
			return "Left as it was";
		default:
			return "Not paused";
	}
};

// Notes on a pause that are not a failure.
const isNote = (pause) => ["skipped", "expired"].includes(pause.status);

export const PauseMessage = ({ pause }) => {
	if (!pause.error_message) return null;
	return isNote(pause) ? (
		<p className="text-sm text-secondary-500 dark:text-secondary-400 break-words">
			{pause.error_message}
		</p>
	) : (
		<Problem>{pause.error_message}</Problem>
	);
};

// Shows which devices were paused in PRTG for a patch run.
const RunPrtgCard = ({ run }) => {
	const pauses = run.prtg_pauses || [];
	if (pauses.length === 0) return null;
	return (
		<section className="card p-4 sm:p-6 space-y-3">
			<h3 className="flex items-center gap-2 text-lg font-medium text-secondary-900 dark:text-white">
				<BellOff className="h-5 w-5" />
				Sensors in PRTG
			</h3>
			{pauses.map((pause) => (
				<div key={pause.id}>
					<p className="text-sm text-secondary-700 dark:text-secondary-200 break-words">
						{pause.device_name && (
							<span className="font-medium">{pause.device_name}: </span>
						)}
						{describePause(pause)}
					</p>
					<PauseMessage pause={pause} />
				</div>
			))}
		</section>
	);
};

export default RunPrtgCard;
