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
			this.disconnect = vi.fn(() =>
				this.dispatchEvent(new Event("disconnect")),
			);
			clients.push(this);
		}
	},
}));

const connect = async () => {
	vi.spyOn(patchingAPI, "openConsole").mockResolvedValue({
		ticket: "a+b",
		password: "secret",
		vm: { name: "web", ref: "100" },
	});
	const view = render(<VmConsole hostId="h1" />);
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

	it("shows why the console cannot be opened", async () => {
		vi.spyOn(patchingAPI, "openConsole").mockRejectedValue({
			response: { data: { error: "The VM is switched off" } },
		});
		render(<VmConsole hostId="h1" />);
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
