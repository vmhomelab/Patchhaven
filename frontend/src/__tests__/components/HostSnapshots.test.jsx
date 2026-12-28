import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import HostSnapshots from "../../components/host/HostSnapshots";
import { patchingAPI } from "../../utils/patchingApi";

const VM = { name: "web", ref: "100", manual: false, hypervisor_name: "Home" };
const OWN = {
	name: "patchmon-1",
	description: "Created by Patchhaven",
	hypervisor_name: "Home",
	created_at: "2026-12-28T03:00:00Z",
	expires_at: null,
	own: { id: "s1", patch_run_id: "r1", status: "ready", delete_after: null },
};
const OTHER = {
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
		...data,
	});
	render(
		<QueryClientProvider client={new QueryClient()}>
			<MemoryRouter>
				<HostSnapshots hostId="h1" />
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

	it("still lists the own ones when the server does not answer", async () => {
		show({ snapshots: [OWN], problem: "Home: timeout" });
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"The snapshots could not be loaded: Home: timeout. Only those taken by Patchhaven are listed.",
		);
		expect(screen.getByText("patchmon-1")).toBeInTheDocument();
	});
});
