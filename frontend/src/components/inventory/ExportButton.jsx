import { useMutation } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useAuth } from "../../contexts/AuthContext";
import { useToast } from "../../contexts/ToastContext";
import { formatError } from "../../utils/api";

/** Downloads a CSV file with `onExport`. Hidden without the permission to export. */
const ExportButton = ({
	onExport,
	label = "Export CSV",
	title = "Download everything that matches the filters",
	disabled,
}) => {
	const toast = useToast();
	const { canExportData } = useAuth();
	const download = useMutation({
		mutationFn: () => onExport(),
		onError: (err) => toast.error(formatError(err)),
	});
	if (!canExportData()) return null;
	return (
		<button
			type="button"
			onClick={() => download.mutate()}
			disabled={download.isPending || disabled}
			className="btn-outline flex items-center justify-center gap-2 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
			title={title}
		>
			<Download className="h-4 w-4" />
			{download.isPending ? "Exporting..." : label}
		</button>
	);
};

export default ExportButton;
