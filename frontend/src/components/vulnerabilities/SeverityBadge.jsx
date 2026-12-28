import { SEVERITY_LABELS } from "../../utils/vulnerabilities";

const CLASSES = {
	critical:
		"bg-danger-600 text-white dark:bg-danger-700 dark:text-white border-transparent",
	high: "bg-danger-100 text-danger-800 dark:bg-danger-900 dark:text-danger-200 border-transparent",
	medium:
		"bg-warning-100 text-warning-800 dark:bg-warning-900 dark:text-warning-200 border-transparent",
	low: "bg-secondary-100 text-secondary-800 dark:bg-secondary-600 dark:text-white border-transparent",
	unknown:
		"text-secondary-600 dark:text-secondary-300 border-secondary-300 dark:border-secondary-500",
};

const SeverityBadge = ({ severity, cvss }) => (
	<span
		className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-xs font-medium whitespace-nowrap ${CLASSES[severity] ?? CLASSES.unknown}`}
	>
		{SEVERITY_LABELS[severity] ?? SEVERITY_LABELS.unknown}
		{cvss != null && <span title="CVSS score">{cvss.toFixed(1)}</span>}
	</span>
);

export default SeverityBadge;
