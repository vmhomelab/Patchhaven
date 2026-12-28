import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import VmConsole from "../../components/host/VmConsole";
import { patchingAPI } from "../../utils/patchingApi";

const { clients } = vi.hoisted(() => ({ clients: [] }));

vi.mock("@novnc/novnc", () => ({
	default: class extends EventTarget {
		constructor(target, url, options) {
			super();
			Object.assign(this, { target, url, options });
			this.focus = vi.fn();
			this.sendCtrlAltDel = vi.fn();
			this.sendCredentials = vi.fn();
			this.disconnect = vi.fn(() =>
				this.dispatchEvent(new Event("disconnect")),
			);
			clients.push(this);
		}
	},
}));

const show = (props) =>
	render(
		<QueryClientProvider client={new QueryClient()}>
			<VmConsole hostId="h1" {...props} />
		</QueryClientProvider>,
	);
const connect = async (password = "secret") => {
	vi.spyOn(patchingAPI, "getVnc").mockResolvedValue(null);
	vi.spyOn(patchingAPI, "openConsole").mockResolvedValue({
		ticket: "a+b",
		password,
		source: "web (100)",
	});
	const view = show();
	await userEvent.click(screen.getByRole("button", { name: "Connect" }));
	await vi.waitFor(() => expect(clients).toHaveLength(1));
	return { ...view, client: clients[0] };
};
const fire = (client, name) => act(() => client.dispatchEvent(new Event(name)));

describe("VmConsole", () => {
	afterEach(() => {
		vi.restoreAllMocks();
		clients.length = 0;
	});

	it("shows the screen and sends Ctrl+Alt+Del", async () => {
		const { client } = await connect();
		expect(patchingAPI.openConsole).toHaveBeenCalledWith("h1");
		expect(client.url).toMatch(/^ws:.*\/api\/v1\/vm-console\?ticket=a%2Bb$/);
		expect(client.options.credentials).toEqual({ password: "secret" });
		await fire(client, "connect");
		expect(screen.getByRole("status")).toHaveTextContent("Connected");
		expect(screen.getByText("web (100)")).toBeInTheDocument();
		await userEvent.click(screen.getByRole("button", { name: "Ctrl+Alt+Del" }));
		expect(client.sendCtrlAltDel).toHaveBeenCalled();
		await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
		expect(client.disconnect).toHaveBeenCalled();
		expect(screen.queryByRole("alert")).toBeNull();
	});

	it("says when the connection is lost or refused", async () => {
		const { client } = await connect();
		await fire(client, "connect");
		await fire(client, "disconnect");
		expect(screen.getByRole("alert")).toHaveTextContent("was lost");
		await userEvent.click(screen.getByRole("button", { name: "Connect" }));
		await vi.waitFor(() => expect(clients).toHaveLength(2));
		await fire(clients[1], "securityfailure");
		await fire(clients[1], "disconnect");
		expect(screen.getByRole("alert")).toHaveTextContent("refused the sign-in");
	});

	it("asks for the credentials the server wants", async () => {
		const { client } = await connect("");
		expect(client.options.credentials).toEqual({});
		await act(() =>
			client.dispatchEvent(
				new CustomEvent("credentialsrequired", {
					detail: { types: ["username", "password"] },
				}),
			),
		);
		await userEvent.type(screen.getByLabelText("User name"), "demo");
		await userEvent.type(screen.getByLabelText("VNC password"), "pw");
		await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
		expect(client.sendCredentials).toHaveBeenCalledWith({
			username: "demo",
			password: "pw",
		});
		expect(screen.queryByLabelText("VNC password")).toBeNull();
	});

	it("saves the VNC server of a host", async () => {
		vi.spyOn(patchingAPI, "getVnc").mockResolvedValue({
			address: "203.0.113.5:5900",
			has_password: true,
		});
		const save = vi.spyOn(patchingAPI, "saveVnc").mockResolvedValue({});
		show({ canManage: true });
		await screen.findByText("203.0.113.5:5900");
		await userEvent.click(screen.getByRole("button", { name: "VNC settings" }));
		const address = screen.getByLabelText("VNC address");
		await userEvent.clear(address);
		await userEvent.type(address, "203.0.113.6");
		await userEvent.type(screen.getByLabelText(/^VNC password/), "pw");
		await userEvent.click(screen.getByRole("button", { name: "Save" }));
		expect(save).toHaveBeenCalledWith("h1", {
			address: "203.0.113.6",
			password: "pw",
		});
		await vi.waitFor(() =>
			expect(screen.queryByLabelText("VNC address")).toBeNull(),
		);
	});

	it("offers the settings only to users who manage hosts", async () => {
		await connect();
		expect(screen.queryByRole("button", { name: "VNC settings" })).toBeNull();
	});

	it("shows why the console cannot be opened", async () => {
		vi.spyOn(patchingAPI, "getVnc").mockResolvedValue(null);
		vi.spyOn(patchingAPI, "openConsole").mockRejectedValue({
			response: { data: { error: "The VM is switched off" } },
		});
		show();
		await userEvent.click(screen.getByRole("button", { name: "Connect" }));
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The VM is switched off",
		);
		expect(screen.getByRole("button", { name: "Connect" })).toBeEnabled();
	});

	it("disconnects when the page is left", async () => {
		const { client, unmount } = await connect();
		unmount();
		expect(client.disconnect).toHaveBeenCalled();
	});
});
