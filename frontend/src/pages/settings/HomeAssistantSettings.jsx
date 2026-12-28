import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { House, Loader2 } from "lucide-react";
import { useState } from "react";
import CertificateNotice from "../../components/patching/CertificateNotice";
import { Check } from "../../components/patching/ScheduleTimeFields";
import SnapshotFields, {
	snapshotBody,
} from "../../components/patching/SnapshotFields";
import { useAuth } from "../../contexts/AuthContext";
import { useToast } from "../../contexts/ToastContext";
import { formatError, homeAssistantAPI } from "../../utils/api";

const QUERY_KEY = ["home-assistant-settings"];
const PLAIN_PORT = 1883;
const TLS_PORT = 8883;

const labelClass =
	"block text-sm font-medium text-secondary-700 dark:text-white";
const cardClass =
	"bg-white dark:bg-secondary-800 rounded-lg p-4 border border-secondary-200 dark:border-secondary-700 space-y-4";
const cardTitleClass = "font-medium text-secondary-900 dark:text-white";

const Status = ({ settings }) => {
	if (!settings.enabled) return null;
	if (settings.last_error) {
		return (
			<p role="alert" className="text-sm text-danger-600 dark:text-danger-400">
				Not connected: {settings.last_error}
			</p>
		);
	}
	return (
		<p className="text-sm text-secondary-600 dark:text-secondary-300">
			{settings.connected ? "Connected to the broker" : "Connecting..."}
		</p>
	);
};

const HomeAssistantForm = ({ settings }) => {
	const queryClient = useQueryClient();
	const toast = useToast();
	const { canManagePatching } = useAuth();
	const [form, setForm] = useState({
		enabled: settings.enabled,
		host: settings.host,
		port: String(settings.port),
		use_tls: settings.use_tls,
		cert_fingerprint: settings.cert_fingerprint,
		username: settings.username,
		password: "",
		discovery_prefix: settings.discovery_prefix,
		allow_install: settings.allow_install,
	});
	const [snapshot, setSnapshot] = useState({
		keepDays: settings.snapshot_keep_days,
		optional: settings.snapshot_optional,
	});
	const [certificate, setCertificate] = useState(null);
	const [trusted, setTrusted] = useState(false);
	const change = (values) => setForm((f) => ({ ...f, ...values }));

	const changeServer = (values) => {
		// Another server has another certificate.
		setCertificate(null);
		setTrusted(false);
		const next = { ...form, ...values };
		const same =
			next.host === settings.host && Number(next.port) === settings.port;
		change({
			...values,
			cert_fingerprint: same ? settings.cert_fingerprint : "",
		});
	};

	const passwordKept =
		settings.password_set &&
		form.host === settings.host &&
		Number(form.port) === settings.port &&
		form.username === settings.username &&
		(form.use_tls || !settings.use_tls);

	const save = useMutation({
		mutationFn: () =>
			homeAssistantAPI.updateSettings({
				...form,
				port: Number(form.port),
				cert_fingerprint:
					certificate && trusted
						? certificate.fingerprint
						: form.cert_fingerprint,
				...snapshotBody(snapshot),
			}),
		onSuccess: ({ data }) => {
			queryClient.setQueryData(QUERY_KEY, data);
			setCertificate(null);
			setTrusted(false);
			change({ password: "", cert_fingerprint: data.cert_fingerprint });
			toast.success(
				data.enabled
					? "The connection works and was saved"
					: "The settings were saved",
			);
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
		<form
			onSubmit={(e) => {
				e.preventDefault();
				save.mutate();
			}}
			className="space-y-6"
		>
			<div className={cardClass}>
				<Check
					label="Show the hosts in Home Assistant"
					hint="Every host becomes a device with its pending updates. Home Assistant finds them by itself through its MQTT integration."
					checked={form.enabled}
					onChange={(e) => change({ enabled: e.target.checked })}
				/>
				<Status settings={settings} />
			</div>

			<div className={cardClass}>
				<h3 className={cardTitleClass}>MQTT broker</h3>
				<p className="text-sm text-secondary-600 dark:text-secondary-300">
					The broker that Home Assistant uses, for example its Mosquitto broker
					add-on. Create a separate user for Patchhaven there.
				</p>
				<div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
					<label className={`${labelClass} sm:col-span-2`}>
						Address
						<input
							type="text"
							value={form.host}
							onChange={(e) => changeServer({ host: e.target.value })}
							required={form.enabled}
							placeholder="homeassistant.local"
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
				<Check
					label="Encrypt the connection (TLS)"
					hint="The broker must be set up for it. Without it, the password crosses the network unencrypted."
					checked={form.use_tls}
					onChange={(e) => {
						const from = e.target.checked ? PLAIN_PORT : TLS_PORT;
						const to = e.target.checked ? TLS_PORT : PLAIN_PORT;
						changeServer({
							use_tls: e.target.checked,
							...(Number(form.port) === from && { port: String(to) }),
						});
					}}
				/>
				<div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
					<label className={labelClass}>
						User name
						<input
							type="text"
							value={form.username}
							onChange={(e) => change({ username: e.target.value })}
							autoComplete="off"
							className="input w-full mt-1"
						/>
					</label>
					<label className={labelClass}>
						Password
						<input
							type="password"
							value={form.password}
							onChange={(e) => change({ password: e.target.value })}
							autoComplete="new-password"
							placeholder={passwordKept ? "Unchanged" : ""}
							className="input w-full mt-1"
						/>
					</label>
				</div>
				<label className={labelClass}>
					Discovery prefix
					<input
						type="text"
						value={form.discovery_prefix}
						onChange={(e) => change({ discovery_prefix: e.target.value })}
						placeholder="homeassistant"
						className="input w-full mt-1"
					/>
					<span className="block mt-1 text-xs font-normal text-secondary-500 dark:text-secondary-400">
						Only change this if you changed it in the MQTT integration of Home
						Assistant.
					</span>
				</label>
				{certificate && (
					<CertificateNotice
						certificate={certificate}
						changed={Boolean(form.cert_fingerprint)}
						trusted={trusted}
						onTrust={setTrusted}
					/>
				)}
			</div>

			<div className={cardClass}>
				<h3 className={cardTitleClass}>Installing updates</h3>
				<Check
					label="Allow Home Assistant to install updates"
					hint="Installing there updates everything on the host, like Patch all here. Patch policies and package exclusions apply. Everyone who can use the broker or your Home Assistant can then start updates."
					checked={form.allow_install}
					disabled={!canManagePatching() && !form.allow_install}
					onChange={(e) => change({ allow_install: e.target.checked })}
				/>
				{form.allow_install && (
					<SnapshotFields value={snapshot} onChange={setSnapshot} />
				)}
			</div>

			<button
				type="submit"
				className="btn-primary"
				disabled={save.isPending || Boolean(certificate && !trusted)}
			>
				{save.isPending
					? "Saving..."
					: form.enabled
						? "Connect and save"
						: "Save"}
			</button>
		</form>
	);
};

const HomeAssistantSettings = () => {
	const { data, error } = useQuery({
		queryKey: QUERY_KEY,
		queryFn: () => homeAssistantAPI.getSettings().then((res) => res.data),
		refetchInterval: 5000,
	});

	return (
		<div className="space-y-6">
			<div className="flex items-center gap-3">
				<div className="p-2 bg-primary-100 dark:bg-primary-900/30 rounded-lg">
					<House className="h-6 w-6 text-primary-600 dark:text-primary-400" />
				</div>
				<div>
					<h1 className="text-xl font-semibold text-secondary-900 dark:text-white">
						Home Assistant
					</h1>
					<p className="text-sm text-secondary-500 dark:text-white">
						Show pending updates in Home Assistant and install them from there
					</p>
				</div>
			</div>
			{data ? (
				<HomeAssistantForm settings={data} />
			) : error ? (
				<p
					role="alert"
					className="text-sm text-danger-600 dark:text-danger-400"
				>
					{formatError(error)}
				</p>
			) : (
				<Loader2 className="h-8 w-8 animate-spin text-primary-500 mx-auto" />
			)}
		</div>
	);
};

export default HomeAssistantSettings;
