import { formatDate } from "../../utils/api";

const STEPS = {
	queued: (to) => `The VM is about to be rolled back to ${to}.`,
	rolling_back: (to) => `The VM is being rolled back to ${to}.`,
	starting: (to) => `The VM was rolled back to ${to} and is being started.`,
};

const INFO =
	"bg-primary-50 dark:bg-primary-900/30 border-primary-200 dark:border-primary-600 text-primary-800 dark:text-primary-200";
const SUCCESS =
	"bg-success-50 dark:bg-success-900/30 border-success-200 dark:border-success-600 text-success-800 dark:text-success-200";
const WARNING =
	"bg-warning-50 dark:bg-warning-900/30 border-warning-200 dark:border-warning-600 text-warning-800 dark:text-warning-200";
const DANGER =
	"bg-danger-50 dark:bg-danger-900/30 border-danger-200 dark:border-danger-600 text-danger-800 dark:text-danger-200";

export const isRollbackActive = (rollback) =>
	Boolean(rollback && !rollback.completed_at);

const describe = (r) => {
	const to = `the snapshot ${r.snapshot_name}`;
	if (r.status === "failed") {
		return [DANGER, `Rolling back to ${to} failed.`];
	}
	if (r.status === "done") {
		const text = `The VM was rolled back to ${to} on ${formatDate(r.completed_at)}.`;
		return [
			r.message ? WARNING : SUCCESS,
			r.start || r.message ? text : `${text} It is switched off.`,
		];
	}
	return [INFO, STEPS[r.status](to)];
};

// How the last rollback of a host is getting on, or how it ended.
const RollbackStatus = ({ rollback }) => {
	const [colors, text] = describe(rollback);
	return (
		<div
			role="status"
			className={`rounded-lg border p-3 text-sm break-words ${colors}`}
		>
			<p>{text}</p>
			{rollback.message && <p className="mt-1">{rollback.message}</p>}
		</div>
	);
};

export default RollbackStatus;
