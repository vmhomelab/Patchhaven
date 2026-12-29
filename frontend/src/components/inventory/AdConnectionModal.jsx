import { useMutation } from "@tanstack/react-query";
import { X } from "lucide-react";
import { useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import { activeDirectoryAPI, formatError } from "../../utils/api";
import CertificateNotice from "../patching/CertificateNotice";
import ModalPortal from "../ui/ModalPortal";

const labelClass =
	"block text-sm font-medium text-secondary-700 dark:text-white";
const hintClass = "mt-1 text-xs text-secondary-500 dark:text-secondary-400";

const AdConnectionModal = ({ connection, onClose }) => {
	const toast = useToast();
	const [form, setForm] = useState(() => ({
		host: connection?.host ?? "",
		port: connection?.port ?? 636,
		username: connection?.username ?? "",
		password: "",
		base_dn: connection?.base_dn ?? "",
		cert_fingerprint: connection?.cert_fingerprint ?? "",
	}));
	const [certificate, setCertificate] = useState(null);
	const [trusted, setTrusted] = useState(false);
	const change = (values) => setForm((f) => ({ ...f, ...values }));
	const passwordNeeded =
		!connection ||
		form.host !== connection.host ||
		Number(form.port) !== connection.port ||
		form.username !== connection.username;

	const changeServer = (values) => {
		// Another server has another certificate.
		const next = { ...form, ...values };
		const same =
			next.host === connection?.host && Number(next.port) === connection.port;
		setCertificate(null);
		setTrusted(false);
		change({
			...values,
			cert_fingerprint: same ? connection.cert_fingerprint : "",
		});
	};

	const save = useMutation({
		mutationFn: () =>
			activeDirectoryAPI.saveConnection({
				...form,
				port: Number(form.port),
				cert_fingerprint:
					certificate && trusted
						? certificate.fingerprint
						: form.cert_fingerprint,
			}),
		onSuccess: ({ data }) => {
			toast.success(
				`The connection works. Read ${data.computers} computer ${data.computers === 1 ? "account" : "accounts"}.`,
			);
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
	});

	return (
		<ModalPortal>
			<div className="fixed inset-0 z-[120] flex items-center justify-center p-4 bg-black/50">
				<div
					role="dialog"
					aria-modal="true"
					aria-labelledby="ad-connection-title"
					className="bg-white dark:bg-secondary-800 rounded-lg shadow-xl max-w-xl w-full max-h-[90vh] overflow-y-auto"
				>
					<div className="flex items-center justify-between p-4 border-b border-secondary-200 dark:border-secondary-600">
						<h3
							id="ad-connection-title"
							className="text-lg font-semibold text-secondary-900 dark:text-white"
						>
							{connection ? "Edit connection" : "Connect Active Directory"}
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
							Patchhaven only reads the domain, over LDAPS. Use an account of
							its own that is just a member of Domain Users. It needs no other
							rights.
						</p>
						<div className="grid grid-cols-1 sm:grid-cols-[1fr_7rem] gap-4">
							<label className={labelClass}>
								Domain controller
								<input
									type="text"
									value={form.host}
									onChange={(e) => changeServer({ host: e.target.value })}
									required
									placeholder="dc01.example.com"
									className="input w-full mt-1"
								/>
							</label>
							<label className={labelClass}>
								Port
								<input
									type="number"
									min={1}
									max={65535}
									value={form.port}
									onChange={(e) => changeServer({ port: e.target.value })}
									required
									className="input w-full mt-1"
								/>
							</label>
						</div>
						<label className={labelClass}>
							User name
							<input
								type="text"
								value={form.username}
								onChange={(e) => change({ username: e.target.value })}
								required
								autoComplete="off"
								placeholder="patchhaven@example.com"
								className="input w-full mt-1"
							/>
						</label>
						<label className={labelClass}>
							Password
							<input
								type="password"
								value={form.password}
								onChange={(e) => change({ password: e.target.value })}
								required={passwordNeeded}
								autoComplete="new-password"
								placeholder={passwordNeeded ? "" : "Unchanged"}
								className="input w-full mt-1"
							/>
						</label>
						<div>
							<label className={labelClass}>
								Search base (optional)
								<input
									type="text"
									value={form.base_dn}
									onChange={(e) => change({ base_dn: e.target.value })}
									placeholder="OU=Servers,DC=example,DC=com"
									className="input w-full mt-1"
								/>
							</label>
							<p className={hintClass}>
								Limits the comparison to one organizational unit and those below
								it. Empty means the whole domain.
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

export default AdConnectionModal;
