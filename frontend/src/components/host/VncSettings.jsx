import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";

const INPUT =
	"w-full px-2 py-1.5 text-sm rounded bg-secondary-700 text-white border border-secondary-600 focus:outline-none focus:ring-2 focus:ring-primary-500";
const BUTTON =
	"px-3 py-1.5 rounded-md text-white text-sm font-medium disabled:opacity-50";

// The VNC server that shows the screen of a host, for providers without an API for it.
const VncSettings = ({ hostId, vnc, onDone }) => {
	const queryClient = useQueryClient();
	const [address, setAddress] = useState(vnc?.address ?? "");
	const [password, setPassword] = useState("");
	const options = {
		onSuccess: async () => {
			await queryClient.invalidateQueries({ queryKey: ["host-vnc", hostId] });
			onDone();
		},
	};
	const save = useMutation({
		mutationFn: () => patchingAPI.saveVnc(hostId, { address, password }),
		...options,
	});
	const remove = useMutation({
		mutationFn: () => patchingAPI.deleteVnc(hostId),
		...options,
	});
	const busy = save.isPending || remove.isPending;
	const error = save.error || remove.error;

	return (
		<form
			onSubmit={(event) => {
				event.preventDefault();
				remove.reset();
				save.mutate();
			}}
			className="space-y-3 rounded-lg border border-secondary-600 p-4"
		>
			<p>
				Only needed when the screen does not come from Proxmox VE or vSphere. At
				Contabo, address and password are in the Customer Control Panel under
				VNC Control.
			</p>
			<div className="grid gap-3 sm:grid-cols-2">
				<label className="space-y-1">
					<span>VNC address</span>
					<input
						required
						value={address}
						onChange={(event) => setAddress(event.target.value)}
						placeholder="203.0.113.5:5900"
						className={INPUT}
					/>
				</label>
				<label className="space-y-1">
					<span>VNC password (optional)</span>
					<input
						type="password"
						autoComplete="new-password"
						value={password}
						onChange={(event) => setPassword(event.target.value)}
						placeholder={
							vnc?.has_password ? "Saved" : "Ask when someone connects"
						}
						className={INPUT}
					/>
				</label>
			</div>
			<p className="text-xs text-secondary-300">
				A saved password is encrypted and lets everyone with remote access
				connect. Without one, and for servers that also want a user name,
				Patchhaven asks each time. VNC itself is usually not encrypted, so use a
				password that you use nowhere else.
			</p>
			{error && (
				<p role="alert" className="text-red-300 break-words">
					{formatError(error)}
				</p>
			)}
			<div className="flex gap-2">
				<button
					type="submit"
					disabled={busy}
					className={`${BUTTON} bg-primary-600 hover:bg-primary-500`}
				>
					Save
				</button>
				{vnc && (
					<button
						type="button"
						disabled={busy}
						onClick={() => {
							save.reset();
							remove.mutate();
						}}
						className={`${BUTTON} bg-red-700 hover:bg-red-600`}
					>
						Remove
					</button>
				)}
			</div>
		</form>
	);
};

export default VncSettings;
