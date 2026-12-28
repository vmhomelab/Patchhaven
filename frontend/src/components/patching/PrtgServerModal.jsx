import { useMutation, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import { formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";
import ModalPortal from "../ui/ModalPortal";
import CertificateNotice from "./CertificateNotice";

const HOURS = [1, 2, 4, 8, 12, 24];
const DEFAULT_MINUTES = 4 * 60;

const PrtgServerModal = ({ server, onClose }) => {
	const queryClient = useQueryClient();
	const toast = useToast();
	const [form, setForm] = useState(() => ({
		name: server?.name ?? "PRTG",
		url: server?.url ?? "",
		api_key: "",
		cert_fingerprint: server?.cert_fingerprint ?? "",
		max_pause_minutes: server?.max_pause_minutes ?? DEFAULT_MINUTES,
	}));
	const [certificate, setCertificate] = useState(null);
	const [trusted, setTrusted] = useState(false);
	const change = (values) => setForm((f) => ({ ...f, ...values }));
	const keyNeeded = !server || form.url !== server.url;
	const minutes = HOURS.map((h) => h * 60);
	if (!minutes.includes(form.max_pause_minutes)) {
		minutes.push(form.max_pause_minutes);
	}

	const changeUrl = (url) => {
		// Another server has another certificate.
		setCertificate(null);
		setTrusted(false);
		change({
			url,
			cert_fingerprint: url === server?.url ? server.cert_fingerprint : "",
		});
	};

	const save = useMutation({
		mutationFn: () => {
			const data = {
				...form,
				cert_fingerprint:
					certificate && trusted
						? certificate.fingerprint
						: form.cert_fingerprint,
			};
			return server
				? patchingAPI.updatePrtgServer(server.id, data)
				: patchingAPI.createPrtgServer(data);
		},
		onSuccess: () => {
			toast.success("The connection works and was saved");
			onClose(true);
		},
		onError: (err) => {
			const found = err.response?.data?.certificate;
			if (found) {
				setCertificate(found);
				setTrusted(false);
			} else {
				toast.error(formatError(err));
			}
		},
		onSettled: () =>
			queryClient.invalidateQueries({ queryKey: ["patching-prtg-servers"] }),
	});

	return (
		<ModalPortal>
			<div className="fixed inset-0 z-[120] flex items-center justify-center p-4 bg-black/50">
				<div
					role="dialog"
					aria-modal="true"
					aria-labelledby="prtg-server-title"
					className="bg-white dark:bg-secondary-800 rounded-lg shadow-xl max-w-xl w-full max-h-[90vh] overflow-y-auto"
				>
					<div className="flex items-center justify-between p-4 border-b border-secondary-200 dark:border-secondary-600">
						<h3
							id="prtg-server-title"
							className="text-lg font-semibold text-secondary-900 dark:text-white"
						>
							{server ? "Edit connection" : "Connect PRTG"}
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
						<p className="text-sm text-secondary-600 dark:text-secondary-300">
							Create the API key in PRTG under Setup, Account Settings, API
							Keys. It needs write access, because a key with less may not pause
							sensors.
						</p>
						<label className="block text-sm font-medium text-secondary-700 dark:text-white">
							Name
							<input
								type="text"
								value={form.name}
								onChange={(e) => change({ name: e.target.value })}
								maxLength={100}
								required
								className="input w-full mt-1"
							/>
						</label>
						<label className="block text-sm font-medium text-secondary-700 dark:text-white">
							Address
							<input
								type="text"
								value={form.url}
								onChange={(e) => changeUrl(e.target.value)}
								required
								placeholder="https://prtg.example.com"
								className="input w-full mt-1"
							/>
						</label>
						<label className="block text-sm font-medium text-secondary-700 dark:text-white">
							API key
							<input
								type="password"
								value={form.api_key}
								onChange={(e) => change({ api_key: e.target.value })}
								required={keyNeeded}
								autoComplete="new-password"
								placeholder={keyNeeded ? "" : "Unchanged"}
								className="input w-full mt-1"
							/>
						</label>
						<div>
							<label className="block text-sm font-medium text-secondary-700 dark:text-white">
								Longest pause
								<select
									value={form.max_pause_minutes}
									onChange={(e) =>
										change({ max_pause_minutes: Number(e.target.value) })
									}
									className="input w-full mt-1"
								>
									{minutes.map((m) => (
										<option key={m} value={m}>
											{m === 60 ? "1 hour" : `${m / 60} hours`}
										</option>
									))}
								</select>
							</label>
							<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
								PRTG then resumes the sensors by itself, even if Patchhaven is
								not running. Choose more than your longest patch run takes.
							</p>
						</div>
						{certificate && (
							<CertificateNotice
								certificate={certificate}
								changed={Boolean(form.cert_fingerprint)}
								trusted={trusted}
								onTrust={setTrusted}
							/>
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
								disabled={save.isPending || (certificate && !trusted)}
							>
								{save.isPending ? "Connecting..." : "Connect and save"}
							</button>
						</div>
					</form>
				</div>
			</div>
		</ModalPortal>
	);
};

export default PrtgServerModal;
