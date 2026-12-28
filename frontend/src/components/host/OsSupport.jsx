import { CalendarClock } from "lucide-react";
import { formatDateOnly } from "../../utils/api";

// The day has no time of day, so the time zone of the user must not move it.
const formatDay = (day) => formatDateOnly(day, "UTC");

const describeEnd = ({ ended, ends_on: endsOn }) => {
	if (!endsOn) return "No security updates any more";
	return ended
		? `No security updates since ${formatDay(endsOn)}`
		: `Security updates until ${formatDay(endsOn)}`;
};

const COLORS = {
	ended:
		"bg-danger-100 text-danger-800 dark:bg-danger-900 dark:text-danger-200",
	ending:
		"bg-warning-100 text-warning-800 dark:bg-warning-900 dark:text-warning-200",
};

/** "ending" matches the server's alert rule. */
const supportLevel = (support, warnDays) => {
	if (support.ended) return "ended";
	return support.days_left <= warnDays ? "ending" : "supported";
};

/** Marks a host whose operating system is out of support or soon will be. */
export const OsSupportBadge = ({ support, warnDays }) => {
	if (!support) return null;
	const level = supportLevel(support, warnDays);
	if (level === "supported") return null;
	return (
		<span
			title={`${support.name}: ${describeEnd(support)}`}
			className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium whitespace-nowrap ${COLORS[level]}`}
		>
			<CalendarClock className="h-3 w-3 flex-shrink-0" aria-hidden="true" />
			{level === "ended"
				? "Out of support"
				: `Support until ${formatDay(support.ends_on)}`}
		</span>
	);
};

/** Spells out until when the operating system of a host gets security updates. */
export const OsSupportText = ({ support, warnDays }) => {
	if (!support) return null;
	const level = supportLevel(support, warnDays);
	return (
		<div className="mt-1 space-y-1 text-xs text-secondary-600 dark:text-secondary-300">
			<p>
				<span
					className={
						level === "supported"
							? ""
							: `inline-block px-2 py-0.5 rounded font-medium ${COLORS[level]}`
					}
				>
					{describeEnd(support)}
				</span>
			</p>
			{level !== "supported" && support.extended_until && (
				<p>
					Extended support ({support.extended_name}), which usually costs extra,
					runs until {formatDay(support.extended_until)}.
				</p>
			)}
		</div>
	);
};
