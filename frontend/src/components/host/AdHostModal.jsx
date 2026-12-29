import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { useEffect, useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import { activeDirectoryAPI, formatError } from "../../utils/api";
import { Muted, Problem } from "../patching/TabParts";
import ModalPortal from "../ui/ModalPortal";

const MODES = [
	{ id: "auto", label: "Find by name" },
	{ id: "computer", label: "Choose an account" },
	{ id: "none", label: "No account" },
];
const MAX_SHOWN = 50;

// Chooses which computer account in the domain belongs to a host.
const AdHostModal = ({ hostId, hostName, current, onClose }) => {
	const toast = useToast();
	const [mode, setMode] = useState(
		current.candidates.length > 0 ? "computer" : current.mode,
	);
	const [chosen, setChosen] = useState(current.computer?.id ?? null);
	const [searchTerm, setSearchTerm] = useState("");
	const [search, setSearch] = useState("");
	useEffect(() => {
		const timer = setTimeout(() => setSearch(searchTerm.trim()), 300);
		return () => clearTimeout(timer);
	}, [searchTerm]);

	const { data, isLoading, error } = useQuery({
		queryKey: ["inventory", "ad", "choices", search],
		queryFn: () =>
			activeDirectoryAPI
				.computers({ all: true, inactive: true, search, limit: MAX_SHOWN })
				.then((r) => r.data),
		enabled: mode === "computer",
	});
	// What fits by name comes first, unless the user looks for something else.
	const first = search
		? []
		: [current.computer, ...current.candidates].filter(Boolean);
	const shown = [
		...first,
		...(data?.items || []).filter((c) => !first.some((f) => f.id === c.id)),
	];

	const save = useMutation({
		mutationFn: () =>
			activeDirectoryAPI.setHost(hostId, {
				mode,
				...(mode === "computer" && { computer_id: chosen }),
			}),
		onSuccess: () => onClose(true),
		onError: (err) => toast.error(formatError(err)),
	});

	return (
		<ModalPortal>
			<div className="fixed inset-0 z-[120] flex items-center justify-center p-4 bg-black/50">
				<div
					role="dialog"
					aria-modal="true"
					aria-labelledby="ad-host-title"
					className="bg-white dark:bg-secondary-800 rounded-lg shadow-xl max-w-lg w-full max-h-[90vh] overflow-y-auto"
				>
					<div className="flex items-center justify-between p-4 border-b border-secondary-200 dark:border-secondary-600">
						<h3
							id="ad-host-title"
							className="text-lg font-semibold text-secondary-900 dark:text-white break-words min-w-0"
						>
							Computer account of {hostName}
						</h3>
						<button
							type="button"
							onClick={() => onClose(false)}
							aria-label="Close"
							className="p-1 rounded text-secondary-600 dark:text-white hover:bg-secondary-100 dark:hover:bg-secondary-700"
						>
							<X className="h-5 w-5" />
						</button>
					</div>
					<form
						onSubmit={(e) => {
							e.preventDefault();
							save.mutate();
						}}
						className="p-4 space-y-4"
					>
						<fieldset className="flex flex-wrap gap-2">
							<legend className="sr-only">Computer account</legend>
							{MODES.map(({ id, label }) => (
								<button
									key={id}
									type="button"
									aria-pressed={mode === id}
									onClick={() => setMode(id)}
									className={`text-sm ${mode === id ? "btn-primary" : "btn-outline"}`}
								>
									{label}
								</button>
							))}
						</fieldset>
						{mode === "computer" && (
							<>
								<input
									type="search"
									value={searchTerm}
									onChange={(e) => setSearchTerm(e.target.value)}
									aria-label="Search computer accounts"
									placeholder="Search by name, unit or description"
									className="input w-full"
								/>
								<div className="max-h-64 overflow-y-auto space-y-2">
									{shown.map((c) => (
										<label
											key={c.id}
											className="flex items-start gap-2 text-sm text-secondary-900 dark:text-white"
										>
											<input
												type="radio"
												name="ad-computer"
												className="mt-0.5"
												checked={chosen === c.id}
												onChange={() => setChosen(c.id)}
											/>
											<span className="min-w-0 break-words">
												{c.dns_name || c.name}
												<span className="block text-xs text-secondary-500 dark:text-secondary-400">
													{[c.ou, c.description, !c.enabled && "disabled"]
														.filter(Boolean)
														.join(" · ")}
												</span>
											</span>
										</label>
									))}
								</div>
								{isLoading && <Muted>Loading...</Muted>}
								{data && shown.length === 0 && (
									<Muted>No computer account matches your search.</Muted>
								)}
								{data?.total > data?.items.length && (
									<Muted>
										{data.total - data.items.length} more. Search to find them.
									</Muted>
								)}
								{error && <Problem>{formatError(error)}</Problem>}
							</>
						)}
						<div className="flex justify-end gap-3">
							<button
								type="button"
								onClick={() => onClose(false)}
								className="btn-outline"
							>
								Cancel
							</button>
							<button
								type="submit"
								className="btn-primary"
								disabled={save.isPending || (mode === "computer" && !chosen)}
							>
								Save
							</button>
						</div>
					</form>
				</div>
			</div>
		</ModalPortal>
	);
};

export default AdHostModal;
