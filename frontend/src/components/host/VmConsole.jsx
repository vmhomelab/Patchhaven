import { Keyboard, Maximize2, Monitor, Power, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { formatError } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";

const LOST =
	"The connection to the console was lost. The VM may have been switched off or moved to another server.";
const REFUSED = "The VNC server of the VM refused the sign-in. Try again.";

const BUTTON =
	"inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-white text-sm font-medium disabled:opacity-50 disabled:cursor-not-allowed";

const consoleUrl = (ticket) => {
	const { protocol, host } = window.location;
	return `${protocol === "https:" ? "wss:" : "ws:"}//${host}/api/v1/vm-console?ticket=${encodeURIComponent(ticket)}`;
};

// The screen of the VM a host runs in, through the hypervisor. It needs neither the agent nor
// the network of the host.
const VmConsole = ({ hostId }) => {
	const [status, setStatus] = useState("idle"); // idle, connecting or connected
	const [vm, setVm] = useState(null);
	const [error, setError] = useState("");
	const frame = useRef(null);
	const screen = useRef(null);
	const rfb = useRef(null);
	const mounted = useRef(false);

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
			setVm(session.vm);
			const client = new RFB(screen.current, consoleUrl(session.ticket), {
				credentials: { password: session.password },
				wsProtocols: ["binary"],
			});
			client.scaleViewport = true;
			client.background = "black";
			let refused = false;
			client.addEventListener("connect", () => {
				setStatus("connected");
				client.focus();
			});
			client.addEventListener("securityfailure", () => {
				refused = true;
			});
			client.addEventListener("credentialsrequired", () => {
				refused = true;
				client.disconnect();
			});
			client.addEventListener("disconnect", () => {
				// It is no longer the current one when the user has disconnected.
				if (rfb.current !== client) return;
				rfb.current = null;
				setStatus("idle");
				setError(refused ? REFUSED : LOST);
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
		setStatus("idle");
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
						{vm ? `${vm.name} (${vm.ref})` : "Console of the VM"}
					</span>
					<span role="status" className="text-sm text-secondary-300">
						{connected ? "Connected" : "Not connected"}
					</span>
				</div>
				<div className="flex items-center gap-2">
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
				<div className="p-4 text-sm text-secondary-200">
					{error ? (
						<p role="alert" className="text-red-300 break-words">
							{error}
						</p>
					) : (
						<p>
							Shows the screen of the VM through Proxmox VE or vSphere, even
							when the network or the agent of the host does not work. Whoever
							connects sees what is on the screen, including a session that
							someone has left open.
						</p>
					)}
				</div>
			)}
			<div ref={screen} className="flex-1 min-h-0 bg-black overflow-hidden" />
		</div>
	);
};

export default VmConsole;
