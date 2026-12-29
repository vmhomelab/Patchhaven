import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Edit, Plus, RefreshCw, Server, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import { useConfirm } from "../../contexts/ConfirmContext";
import { useToast } from "../../contexts/ToastContext";
import { formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";
import PrtgHostModal from "./PrtgHostModal";
import { DevicesLoading, pollWhileLoading } from "./PrtgLoading";
import PrtgServerModal from "./PrtgServerModal";
import { describePause, PauseMessage } from "./RunPrtgCard";
import { Muted, Problem, Section, Table } from "./TabParts";

const HostDevices = ({ host, complete }) => {
	if (host.mode === "never") return <Muted>Never paused</Muted>;
	if (host.devices.length === 0)
		return <Muted>{complete ? "Not found" : "Not known yet"}</Muted>;
	return (
		<>
			{host.devices.map((d) => (
				<div key={`${d.server_id}/${d.id}`}>
					{d.name}
					{d.address && ` (${d.address})`}
					{d.missing && <Problem>No longer in PRTG</Problem>}
				</div>
			))}
			{host.mode === "devices" && (
				<span className="block text-xs text-secondary-500 dark:text-secondary-400">
					Chosen by hand
				</span>
			)}
		</>
	);
};

const PrtgTab = () => {
	const queryClient = useQueryClient();
	const toast = useToast();
	const confirm = useConfirm();
	const { canManageSettings, canManageHosts } = useAuth();
	const [editing, setEditing] = useState(null); // a connection, or {} for a new one
	const [assigning, setAssigning] = useState(null); // a host

	const {
		data: servers = [],
		isLoading,
		error,
	} = useQuery({
		queryKey: ["patching-prtg-servers"],
		queryFn: patchingAPI.getPrtgServers,
	});
	const connected = servers.length > 0;
	const {
		data: found,
		isLoading: hostsLoading,
		error: hostsError,
	} = useQuery({
		queryKey: ["patching-prtg-hosts"],
		queryFn: () => patchingAPI.getPrtgHosts(),
		enabled: connected,
		refetchInterval: pollWhileLoading,
	});
	const { data: pauses = [] } = useQuery({
		queryKey: ["patching-prtg-pauses"],
		queryFn: patchingAPI.getPrtgPauses,
		enabled: connected,
		refetchInterval: 15 * 1000,
	});

	const refresh = () => {
		for (const key of ["servers", "hosts", "devices", "pauses"]) {
			queryClient.invalidateQueries({ queryKey: [`patching-prtg-${key}`] });
		}
	};
	const onError = (err) => toast.error(formatError(err));
	const search = useMutation({
		mutationFn: () => patchingAPI.getPrtgHosts(true),
		onSuccess: (data) =>
			queryClient.setQueryData(["patching-prtg-hosts"], data),
		onError,
	});
	const searching = search.isPending || Boolean(found?.loading);
	const remove = useMutation({
		mutationFn: (server) => patchingAPI.deletePrtgServer(server.id),
		onSuccess: () => toast.success("Connection deleted"),
		onError,
		onSettled: refresh,
	});
	const askDelete = async (server) => {
		const ok = await confirm({
			title: "Delete connection",
			message: `Delete the connection "${server.name}"? Patchhaven resumes what it has paused there. Later patch runs and restarts can raise alarms in PRTG again.`,
			confirmLabel: "Delete connection",
		});
		if (ok) remove.mutate(server);
	};

	return (
		<div className="mt-4 space-y-4">
			<p className="text-sm text-secondary-600 dark:text-secondary-400 max-w-3xl">
				Patchhaven can pause the sensors of a host in PRTG before it patches or
				restarts the host, and resume them once the host is back. This applies
				to every patch run and every restart started from Patchhaven.
			</p>
			{error && <Problem>{formatError(error)}</Problem>}

			<Section
				title="Connections"
				action={
					canManageSettings() && (
						<button
							type="button"
							onClick={() => setEditing({})}
							className="btn-primary flex items-center gap-2"
						>
							<Plus className="h-4 w-4" />
							Connect PRTG
						</button>
					)
				}
			>
				{!isLoading && !error && !connected && (
					<Muted>
						No connections yet.
						{!canManageSettings() &&
							" Adding one needs the permission to manage settings."}
					</Muted>
				)}
				{servers.map((server) => (
					<div
						key={server.id}
						className="flex flex-wrap items-center justify-between gap-3"
					>
						<div className="flex items-start gap-3 min-w-0">
							<Server className="h-5 w-5 mt-0.5 shrink-0 text-secondary-500 dark:text-secondary-400" />
							<div className="min-w-0">
								<p className="text-sm font-medium text-secondary-900 dark:text-white break-words">
									{server.name}
								</p>
								{server.url && <Muted>{server.url}</Muted>}
							</div>
						</div>
						{canManageSettings() && (
							<div className="flex items-center gap-2">
								<button
									type="button"
									onClick={() => setEditing(server)}
									aria-label={`Edit ${server.name}`}
									title="Edit"
									className="btn-outline p-2"
								>
									<Edit className="h-4 w-4" />
								</button>
								<button
									type="button"
									onClick={() => askDelete(server)}
									aria-label={`Delete ${server.name}`}
									title="Delete"
									className="btn-outline p-2 text-danger-600 dark:text-danger-400"
								>
									<Trash2 className="h-4 w-4" />
								</button>
							</div>
						)}
					</div>
				))}
				{hostsError && <Problem>{formatError(hostsError)}</Problem>}
				{(found?.problems || []).map((problem) => (
					<Problem key={problem}>{problem}</Problem>
				))}
			</Section>

			{connected && (
				<Section title="Recent pauses">
					{pauses.length === 0 ? (
						<Muted>Nothing has been paused yet.</Muted>
					) : (
						<Table head={["Host", "Device", "Reason", "Pause"]}>
							{pauses.map((pause) => (
								<tr key={pause.id}>
									<td className="py-2 pr-4">{pause.host_name}</td>
									<td className="py-2 pr-4">
										{pause.device_name}
										<span className="block text-xs text-secondary-500 dark:text-secondary-400">
											{pause.server_name}
										</span>
									</td>
									<td className="py-2 pr-4">
										{pause.patch_run_id ? (
											<Link
												to={`/patching/runs/${pause.patch_run_id}`}
												className="text-primary-600 dark:text-primary-400 hover:underline"
											>
												{pause.restart ? "Patch run and restart" : "Patch run"}
											</Link>
										) : pause.restart ? (
											"Restart"
										) : (
											"Patch run"
										)}
									</td>
									<td className="py-2 pr-4">
										{describePause(pause)}
										<PauseMessage pause={pause} />
									</td>
								</tr>
							))}
						</Table>
					)}
				</Section>
			)}

			{connected && (
				<Section
					title="Devices of each host"
					action={
						<button
							type="button"
							onClick={() => search.mutate()}
							disabled={searching}
							className="btn-outline flex items-center gap-2 text-sm"
						>
							<RefreshCw
								className={`h-4 w-4 ${searching ? "animate-spin" : ""}`}
							/>
							Search again
						</button>
					}
				>
					<Muted>
						Patchhaven finds the devices by the IP address or host name entered
						in PRTG. Choose them yourself where that does not work.
					</Muted>
					{searching && <DevicesLoading />}
					{hostsLoading ? (
						<Muted>Loading...</Muted>
					) : (
						<Table head={["Host", "Devices in PRTG", ""]}>
							{(found?.hosts || []).map((host) => (
								<tr key={host.host_id}>
									<td className="py-2 pr-4">{host.host_name}</td>
									<td className="py-2 pr-4">
										<HostDevices
											host={host}
											complete={!found.loading && !found.problems?.length}
										/>
									</td>
									<td className="py-2 text-right">
										{canManageHosts() && (
											<button
												type="button"
												onClick={() => setAssigning(host)}
												aria-label={`Choose the devices of ${host.host_name}`}
												title="Choose devices"
												className="btn-outline p-2"
											>
												<Edit className="h-4 w-4" />
											</button>
										)}
									</td>
								</tr>
							))}
						</Table>
					)}
				</Section>
			)}

			{editing && (
				<PrtgServerModal
					server={editing.id ? editing : null}
					onClose={(saved) => {
						setEditing(null);
						if (saved) refresh();
					}}
				/>
			)}
			{assigning && (
				<PrtgHostModal
					host={assigning}
					onClose={(saved) => {
						setAssigning(null);
						if (saved) refresh();
					}}
				/>
			)}
		</div>
	);
};

export default PrtgTab;
