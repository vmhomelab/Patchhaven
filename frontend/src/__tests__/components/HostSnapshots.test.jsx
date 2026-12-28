import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
	fireEvent,
	render,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import HostSnapshots from "../../components/host/HostSnapshots";
import { patchingAPI } from "../../utils/patchingApi";

const auth = { canManageHosts: () => true, canManagePatching: () => true };
vi.mock("../../contexts/AuthContext", () => ({ useAuth: () => auth }));

const VM = {
	name: "web",
	ref: "100",
	manual: false,
	hypervisor_name: "Home",
	hypervisor_kind: "proxmox",
};
const OWN = {
	id: "patchmon-1",
	listed: true,
	name: "patchmon-1",
	description: "Created by Patchhaven",
	hypervisor_name: "Home",
	created_at: "2026-12-28T03:00:00Z",
	expires_at: null,
	own: { id: "s1", patch_run_id: "r1", status: "ready", delete_after: null },
};
const OTHER = {
	id: "before-upgrade",
	listed: true,
	name: "before-upgrade",
	description: "Taken by hand",
	hypervisor_name: "Home",
	created_at: null,
	expires_at: null,
	own: null,
};

const show = (data) => {
	vi.spyOn(patchingAPI, "getHostSnapshots").mockResolvedValue({
		vm: VM,
		snapshots: [],
		problem: "",
		rollback: null,
		...data,
	});
	render(
		<QueryClientProvider client={new QueryClient()}>
			<MemoryRouter>
				<HostSnapshots hostId="h1" hostName="Web server" />
			</MemoryRouter>
		</QueryClientProvider>,
	);
};

describe("HostSnapshots", () => {
	afterEach(() => vi.restoreAllMocks());

	it("tells own snapshots from those of others", async () => {
		show({ snapshots: [OWN, OTHER] });
		const own = within(await screen.findByRole("row", { name: /^patchmon-1/ }));
		expect(own.getByText("Patchhaven")).toBeInTheDocument();
		expect(own.getByRole("link", { name: "View patch run" })).toHaveAttribute(
			"href",
			"/patching/runs/r1",
		);
		const other = within(screen.getByRole("row", { name: /^before-upgrade/ }));
		expect(other.getByText("Someone else")).toBeInTheDocument();
		expect(other.getByText("Not automatically")).toBeInTheDocument();
		expect(other.getByText("Taken by hand")).toBeInTheDocument();
	});

	it("says when the VM has none", async () => {
		show({});
		expect(
			await screen.findByText("This VM has no snapshots."),
		).toBeInTheDocument();
	});

	it("says when the host is not assigned to a VM", async () => {
		show({ vm: null });
		expect(await screen.findByRole("status")).toHaveTextContent(
			"not assigned to a VM",
		);
		expect(
			screen.getByRole("link", { name: "Patching, Snapshots" }),
		).toHaveAttribute("href", "/patching?tab=snapshots");
		expect(screen.queryByText("This VM has no snapshots.")).toBeNull();
	});

	it("rolls back only after the name of the host was typed", async () => {
		const rollBack = vi
			.spyOn(patchingAPI, "rollBackHost")
			.mockRejectedValueOnce(new Error("The VM is locked"))
			.mockResolvedValue({});
		show({ snapshots: [OTHER] });
		fireEvent.click(await screen.findByRole("button", { name: "Roll back" }));
		const dialog = within(screen.getByRole("dialog"));
		expect(dialog.getByText("before-upgrade")).toBeInTheDocument();
		expect(dialog.queryByText(/Contabo also deletes/)).toBeNull();
		const button = dialog.getByRole("button", { name: "Roll back" });
		const name = dialog.getByLabelText("Type Web server to confirm");
		fireEvent.change(name, { target: { value: "web" } });
		expect(button).toBeDisabled();
		fireEvent.change(name, { target: { value: "Web server" } });
		fireEvent.click(dialog.getByLabelText("Start the VM afterwards"));
		fireEvent.click(button);
		expect(await dialog.findByRole("alert")).toHaveTextContent(
			"The VM is locked",
		);
		expect(rollBack).toHaveBeenCalledWith("h1", "before-upgrade", false);
		fireEvent.click(button);
		await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
	});

	it("offers no rollback without both permissions", async () => {
		vi.spyOn(auth, "canManagePatching").mockReturnValue(false);
		show({ snapshots: [OTHER] });
		await screen.findByText("before-upgrade");
		expect(screen.queryByRole("button", { name: "Roll back" })).toBeNull();
	});

	it("shows a rollback in progress and blocks another one", async () => {
		show({
			snapshots: [OTHER],
			rollback: {
				status: "rolling_back",
				snapshot_name: "before-upgrade",
				completed_at: null,
			},
		});
		expect(await screen.findByRole("status")).toHaveTextContent(
			"The VM is being rolled back to the snapshot before-upgrade.",
		);
		expect(screen.getByRole("button", { name: "Roll back" })).toBeDisabled();
	});

	it("says why a rollback failed", async () => {
		show({
			rollback: {
				status: "failed",
				snapshot_name: "before-upgrade",
				message: "Not the most recent snapshot",
				completed_at: "2026-12-28T03:00:00Z",
			},
		});
		expect(await screen.findByRole("status")).toHaveTextContent(
			"failed.Not the most recent snapshot",
		);
	});

	it("still lists the own ones when the server does not answer", async () => {
		show({ snapshots: [OWN], problem: "Home: timeout" });
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The snapshots could not be loaded: Home: timeout. Only those taken by Patchhaven are listed.",
		);
		expect(screen.getByText("patchmon-1")).toBeInTheDocument();
	});
});
