import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import PrtgTab from "../../components/patching/PrtgTab";
import RunPrtgCard from "../../components/patching/RunPrtgCard";
import { patchingAPI } from "../../utils/patchingApi";

const auth = vi.hoisted(() => ({ allowed: true }));
vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({
		canManageSettings: () => auth.allowed,
		canManageHosts: () => auth.allowed,
	}),
}));
vi.mock("../../contexts/ToastContext", () => ({
	useToast: () => ({ error: vi.fn(), success: vi.fn() }),
}));
vi.mock("../../contexts/ConfirmContext", () => ({
	useConfirm: () => async () => true,
}));

const SERVER = {
	id: "s1",
	name: "Monitoring",
	url: "https://prtg.lan",
	cert_fingerprint: "ab".repeat(32),
	max_pause_minutes: 240,
};
const WEB = { server_id: "s1", id: 2001, name: "web", address: "10.0.0.5" };
const PAUSE = {
	id: "p1",
	server_name: "Monitoring",
	device_name: "web",
	host_name: "web-01",
	patch_run_id: "r1",
	restart: true,
	status: "resumed",
	error_message: null,
	created_at: "2026-12-28T03:00:00Z",
	resumed_at: "2026-12-28T03:20:00Z",
};

const renderTab = () =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<MemoryRouter>
				<PrtgTab />
			</MemoryRouter>
		</QueryClientProvider>,
	);
const fill = (label, value) =>
	fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name) => fireEvent.click(screen.getByRole("button", { name }));

describe("PrtgTab", () => {
	beforeEach(() => {
		auth.allowed = true;
		vi.spyOn(patchingAPI, "getPrtgServers").mockResolvedValue([SERVER]);
		vi.spyOn(patchingAPI, "getPrtgHosts").mockResolvedValue({
			hosts: [
				{ host_id: "h1", host_name: "web-01", mode: "auto", devices: [WEB] },
				{ host_id: "h2", host_name: "db-01", mode: "auto", devices: [] },
				{ host_id: "h3", host_name: "lab", mode: "never", devices: [] },
			],
			problems: [],
		});
		vi.spyOn(patchingAPI, "getPrtgPauses").mockResolvedValue([PAUSE]);
		vi.spyOn(patchingAPI, "getPrtgDevices").mockResolvedValue({
			devices: [
				{ ...WEB, group: "Servers" },
				{
					server_id: "s1",
					id: 2002,
					name: "db",
					address: "db.lan",
					group: "Servers",
				},
			],
			problems: [],
		});
	});
	afterEach(() => vi.restoreAllMocks());

	it("saves a connection only after its certificate is confirmed", async () => {
		const fingerprint = "0f".repeat(32);
		const create = vi
			.spyOn(patchingAPI, "createPrtgServer")
			.mockRejectedValueOnce({
				response: {
					data: {
						certificate: {
							fingerprint,
							subject: "CN=prtg.lan",
							not_after: "2027-12-28T03:00:00Z",
						},
					},
				},
			})
			.mockResolvedValueOnce({});
		renderTab();
		click("Connect PRTG");
		fill("Address", "prtg.lan");
		fill("API key", "secret");
		fill("Longest pause", "120");
		click("Connect and save");
		fireEvent.click(await screen.findByLabelText("I trust this certificate"));
		click("Connect and save");
		await waitFor(() =>
			expect(create).toHaveBeenLastCalledWith({
				name: "PRTG",
				url: "prtg.lan",
				api_key: "secret",
				cert_fingerprint: fingerprint,
				max_pause_minutes: 120,
			}),
		);
	});

	it("asks for the API key again when the address changes", async () => {
		renderTab();
		await screen.findByText("https://prtg.lan");
		click("Edit Monitoring");
		expect(screen.getByLabelText("API key")).not.toBeRequired();
		fill("Address", "https://other.lan");
		expect(screen.getByLabelText("API key")).toBeRequired();
	});

	it("lets a user choose the devices of a host", async () => {
		const set = vi.spyOn(patchingAPI, "setPrtgHost").mockResolvedValue({});
		renderTab();
		await screen.findByText("db-01");
		click("Choose the devices of db-01");
		click("Choose devices");
		expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
		fill("Search devices", "db.");
		fireEvent.click(await screen.findByLabelText("db (db.lan)"));
		expect(screen.queryByLabelText("web (10.0.0.5)")).toBeNull();
		click("Save");
		await waitFor(() =>
			expect(set).toHaveBeenCalledWith("h2", {
				mode: "devices",
				devices: [{ server_id: "s1", id: 2002 }],
			}),
		);
	});

	it("says that the devices are still loading", async () => {
		patchingAPI.getPrtgHosts.mockResolvedValue({
			hosts: [{ host_id: "h2", host_name: "db-01", mode: "auto", devices: [] }],
			problems: [],
			loading: true,
		});
		patchingAPI.getPrtgDevices.mockResolvedValue({
			devices: [],
			problems: [],
			loading: true,
		});
		renderTab();
		expect(await screen.findByText("Not known yet")).toBeInTheDocument();
		click("Choose the devices of db-01");
		click("Choose devices");
		await waitFor(() =>
			expect(screen.getAllByText(/Loading the devices from PRTG/)).toHaveLength(
				2,
			),
		);
	});

	it("only shows what is there without permissions", async () => {
		auth.allowed = false;
		renderTab();
		expect(await screen.findByText("web (10.0.0.5)")).toBeInTheDocument();
		expect(screen.getByText("Never paused")).toBeInTheDocument();
		expect(await screen.findByText("Patch run and restart")).toHaveAttribute(
			"href",
			"/patching/runs/r1",
		);
		expect(screen.getAllByRole("button")).toHaveLength(1);
	});
});

describe("RunPrtgCard", () => {
	it("shows why a device was not paused", () => {
		render(
			<RunPrtgCard
				run={{
					prtg_pauses: [
						{ ...PAUSE, status: "failed", error_message: "PRTG: no access" },
					],
				}}
			/>,
		);
		expect(screen.getByText("Not paused")).toBeInTheDocument();
		expect(screen.getByText("PRTG: no access")).toBeInTheDocument();
	});

	it("stays away when nothing was paused", () => {
		const { container } = render(<RunPrtgCard run={{ prtg_pauses: [] }} />);
		expect(container).toBeEmptyDOMElement();
	});
});
