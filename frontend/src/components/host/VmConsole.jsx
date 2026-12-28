import { useQuery } from "@tanstack/react-query";
import {
	Keyboard,
	Maximize2,
	Monitor,
	Power,
	RefreshCw,
	Settings,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";
import VncSettings from "./VncSettings";

const LOST =
	"The connection to the console was lost. The VM may have been switched off or moved to another server.";
const REFUSED =
	"The VNC server refused the sign-in. Check the credentials and try again.";
const UNSUPPORTED =
	"The VNC server uses a kind of encryption that is not supported here. Allow sign-in with a VNC password on it.";

const BUTTON =
	"inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-white text-sm font-medium disabled:opacity-50 disabled:cursor-not-allowed";

const consoleUrl = (ticket) => {
	const { protocol, host } = window.location;
	return `${protocol === "https:" ? "wss:" : "ws:"}//${host}/api/v1/vm-console?ticket=${encodeURIComponent(ticket)}`;
};

const INPUT =
	"px-2 py-1.5 text-sm rounded bg-secondary-700 text-white border border-secondary-600 focus:outline-none focus:ring-2 focus:ring-primary-500";

// Asks for what the VNC server wants to know. Nothing of it is saved.
const Credentials = ({ types, onSubmit }) => {
	const submit = (event) => {
		event.preventDefault();
		onSubmit(Object.fromEntries(new FormData(event.currentTarget)));
	};
	return (
		<form onSubmit={submit} className="flex flex-wrap items-end gap-3">
			{types.includes("username") && (
				<label className="flex flex-col gap-1">
					User name
					<input name="username" autoComplete="off" className={INPUT} />
				</label>
			)}
			{types.includes("password") && (
				<label className="flex flex-col gap-1">
					VNC password
					<input
						name="password"
						type="password"
						autoComplete="off"
						className={INPUT}
					/>
				</label>
			)}
			<button
				type="submit"
				className={`${BUTTON} bg-primary-600 hover:bg-primary-500`}
			>
				Sign in
			</button>
		</form>
	);
};

// The screen of a host: of the VM it runs in, through the hypervisor, or of a VNC server that
// is saved for it. It needs neither the agent nor, with a hypervisor, the network of the host.
const VmConsole = ({ hostId, canManage = false }) => {
	const [status, setStatus] = useState("idle"); // idle, connecting or connected
	const [source, setSource] = useState("");
	const [wanted, setWanted] = useState(null); // credentials the server asks for
	const [showSettings, setShowSettings] = useState(false);
	const [error, setError] = useState("");
	const frame = useRef(null);
	const screen = useRef(null);
	const rfb = useRef(null);
	const mounted = useRef(false);
	const { data: vnc } = useQuery({
		queryKey: ["host-vnc", hostId],
		queryFn: () => patchingAPI.getVnc(hostId),
	});

	useEffect(() => {
		mounted.current = true;
		return () => {
			mounted.current = false;
			rfb.current?.disconnect();
			rfb.current = null;
		};
	}, []);

	const connect = async () => {
		setStatus("connecting");
		setError("");
		try {
			const [{ default: RFB }, session] = await Promise.all([
				import("@novnc/novnc"),
				patchingAPI.openConsole(hostId),
			]);
			if (!mounted.current) return;
			setSource(session.source);
			setShowSettings(false);
			const client = new RFB(screen.current, consoleUrl(session.ticket), {
				credentials: session.password ? { password: session.password } : {},
				wsProtocols: ["binary"],
			});
			client.scaleViewport = true;
			client.background = "black";
			let reason = LOST;
			client.addEventListener("connect", () => {
				setStatus("connected");
				client.focus();
			});
			client.addEventListener("securityfailure", () => {
				reason = REFUSED;
			});
			client.addEventListener("credentialsrequired", (event) => {
				setWanted(event.detail.types);
			});
			client.addEventListener("serververification", () => {
				reason = UNSUPPORTED;
				client.disconnect();
			});
			client.addEventListener("disconnect", () => {
				// It is no longer the current one when the user has disconnected.
				if (rfb.current !== client) return;
				rfb.current = null;
				setWanted(null);
				setStatus("idle");
				setError(reason);
			});
			rfb.current = client;
		} catch (err) {
			if (!mounted.current) return;
			setStatus("idle");
			setError(formatError(err));
		}
	};

	const disconnect = () => {
		const client = rfb.current;
		rfb.current = null;
		client?.disconnect();
		setWanted(null);
		setStatus("idle");
	};

	const signIn = (credentials) => {
		setWanted(null);
		rfb.current?.sendCredentials(credentials);
	};

	const sendCtrlAltDel = () => {
		rfb.current?.sendCtrlAltDel();
		rfb.current?.focus();
	};

	const connected = status === "connected";
	return (
		<div
			ref={frame}
			className="flex flex-col h-[75vh] min-h-[540px] bg-secondary-800 rounded-lg overflow-hidden"
		>
			<div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-secondary-600">
				<div className="flex items-center gap-2 text-white">
					<Monitor className="h-5 w-5 text-primary-500" />
					<span className="font-medium">
						{source || vnc?.address || "Console of the VM"}
					</span>
					<span role="status" className="text-sm text-secondary-300">
						{connected ? "Connected" : "Not connected"}
					</span>
				</div>
				<div className="flex items-center gap-2">
					{canManage && status === "idle" && (
						<button
							type="button"
							onClick={() => setShowSettings((open) => !open)}
							aria-expanded={showSettings}
							className={`${BUTTON} bg-secondary-600 hover:bg-secondary-500`}
						>
							<Settings className="h-4 w-4" />
							VNC settings
						</button>
					)}
					{status !== "idle" && !connected && (
						<button
							type="button"
							onClick={disconnect}
							className={`${BUTTON} bg-secondary-600 hover:bg-secondary-500`}
						>
							Cancel
						</button>
					)}
					{connected ? (
						<>
							<button
								type="button"
								onClick={sendCtrlAltDel}
								className={`${BUTTON} bg-secondary-600 hover:bg-secondary-500`}
							>
								<Keyboard className="h-4 w-4" />
								Ctrl+Alt+Del
							</button>
							<button
								type="button"
								onClick={() => frame.current?.requestFullscreen?.()}
								className={`${BUTTON} bg-secondary-600 hover:bg-secondary-500`}
							>
								<Maximize2 className="h-4 w-4" />
								Full screen
							</button>
							<button
								type="button"
								onClick={disconnect}
								className={`${BUTTON} bg-red-700 hover:bg-red-600`}
							>
								<Power className="h-4 w-4" />
								Disconnect
							</button>
						</>
					) : (
						<button
							type="button"
							onClick={connect}
							disabled={status === "connecting"}
							className={`${BUTTON} bg-primary-600 hover:bg-primary-500`}
						>
							<RefreshCw
								className={`h-4 w-4 ${status === "connecting" ? "animate-spin" : ""}`}
							/>
							{status === "connecting" ? "Connecting..." : "Connect"}
						</button>
					)}
				</div>
			</div>
			{!connected && (
				<div className="p-4 space-y-4 text-sm text-secondary-200">
					{showSettings && (
						<VncSettings
							hostId={hostId}
							vnc={vnc}
							onDone={() => {
								setSource("");
								setError("");
								setShowSettings(false);
							}}
						/>
					)}
					{wanted ? (
						<Credentials types={wanted} onSubmit={signIn} />
					) : error ? (
						<p role="alert" className="text-red-300 break-words">
							{error}
						</p>
					) : (
						<p>
							{vnc
								? "Shows the screen from the VNC server that is saved for this host."
								: "Shows the screen of the VM through Proxmox VE or vSphere, even when the network or the agent of the host does not work. For other servers, such as those at Contabo, enter the VNC address under VNC settings."}{" "}
							Whoever connects sees what is on the screen, including a session
							that someone has left open.
						</p>
					)}
				</div>
			)}
			<div ref={screen} className="flex-1 min-h-0 bg-black overflow-hidden" />
		</div>
	);
};

export default VmConsole;
