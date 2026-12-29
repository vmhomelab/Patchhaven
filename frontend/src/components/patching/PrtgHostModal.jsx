import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import { formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";
import ModalPortal from "../ui/ModalPortal";
import { DevicesLoading, pollWhileLoading } from "./PrtgLoading";
import { Check } from "./ScheduleTimeFields";
import { Muted, Problem } from "./TabParts";

const MODES = [
	{ id: "auto", label: "Find devices by address" },
	{ id: "devices", label: "Choose devices" },
	{ id: "never", label: "Never pause" },
];
const MAX_SHOWN = 100;
const keyOf = (device) => `${device.server_id}/${device.id}`;

// Chooses which devices in PRTG are paused for a host.
const PrtgHostModal = ({ host, onClose }) => {
	const toast = useToast();
	const [mode, setMode] = useState(host.mode);
	const [search, setSearch] = useState("");
	const [chosen, setChosen] = useState(
		() => new Map(host.devices.map((d) => [keyOf(d), d])),
	);
	const { data, isLoading, error } = useQuery({
		queryKey: ["patching-prtg-devices"],
		queryFn: patchingAPI.getPrtgDevices,
		enabled: mode === "devices",
		staleTime: 60 * 1000,
		refetchInterval: pollWhileLoading,
	});

	const wanted = search.trim().toLowerCase();
	const others = (data?.devices || [])
		.filter(
			(d) =>
				!chosen.has(keyOf(d)) &&
				[d.name, d.address, d.group].some((text) =>
					text.toLowerCase().includes(wanted),
				),
		)
		.sort((a, b) => a.name.localeCompare(b.name));
	const shown = [...chosen.values(), ...others.slice(0, MAX_SHOWN)];

	const toggle = (device) =>
		setChosen((old) => {
			const next = new Map(old);
			if (!next.delete(keyOf(device))) next.set(keyOf(device), device);
			return next;
		});

	const save = useMutation({
		mutationFn: () =>
			patchingAPI.setPrtgHost(host.host_id, {
				mode,
				devices:
					mode === "devices"
						? [...chosen.values()].map(({ server_id, id }) => ({
								server_id,
								id,
							}))
						: [],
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
					aria-labelledby="prtg-host-title"
					className="bg-white dark:bg-secondary-800 rounded-lg shadow-xl max-w-lg w-full max-h-[90vh] overflow-y-auto"
				>
					<div className="flex items-center justify-between p-4 border-b border-secondary-200 dark:border-secondary-600">
						<h3
							id="prtg-host-title"
							className="text-lg font-semibold text-secondary-900 dark:text-white break-words min-w-0"
						>
							PRTG devices of {host.host_name}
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
							<legend className="sr-only">Devices</legend>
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
						{mode === "devices" && (
							<>
								<input
									type="search"
									value={search}
									onChange={(e) => setSearch(e.target.value)}
									aria-label="Search devices"
									placeholder="Search by name, address or group"
									className="input w-full"
								/>
								<div className="max-h-64 overflow-y-auto space-y-2">
									{shown.map((device) => (
										<Check
											key={keyOf(device)}
											label={`${device.name}${device.address ? ` (${device.address})` : ""}`}
											checked={chosen.has(keyOf(device))}
											onChange={() => toggle(device)}
										/>
									))}
								</div>
								{(isLoading || data?.loading) && <DevicesLoading />}
								{others.length > MAX_SHOWN && (
									<Muted>
										{others.length - MAX_SHOWN} more. Search to find them.
									</Muted>
								)}
								{error && <Problem>{formatError(error)}</Problem>}
								{(data?.problems || []).map((problem) => (
									<Problem key={problem}>{problem}</Problem>
								))}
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
								disabled={
									save.isPending || (mode === "devices" && chosen.size === 0)
								}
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

export default PrtgHostModal;
