import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	AdSummary,
	HostActiveDirectory,
} from "../../components/host/ActiveDirectoryInfo";
import ActiveDirectory from "../../components/inventory/ActiveDirectory";
import { activeDirectoryAPI } from "../../utils/api";

const auth = vi.hoisted(() => ({ allowed: true }));
vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({
		canManageSettings: () => auth.allowed,
		canManageHosts: () => auth.allowed,
		canExportData: () => auth.allowed,
	}),
}));
vi.mock("../../contexts/ToastContext", () => ({
	useToast: () => ({ error: vi.fn(), success: vi.fn() }),
}));
vi.mock("../../contexts/ConfirmContext", () => ({
	useConfirm: () => async () => true,
}));

const WEB = {
	id: "c1",
	name: "WEB01",
	dns_name: "web01.ad.lab.test",
	ou: "Servers / Web",
	description: "Intranet",
	managed_by: "Anna Beispiel",
	os: "Windows Server 2022 Standard",
	enabled: true,
	last_logon_at: "2026-12-26T09:00:00Z",
	linked: false,
	hosts: [],
};
const CONNECTION = {
	host: "dc01.ad.lab.test",
	port: 636,
	username: "reader@ad.lab.test",
	base_dn: "",
	cert_fingerprint: "ab".repeat(32),
};
const STATUS = {
	connected: true,
	connection: CONNECTION,
	computers: 10,
	linked: 6,
	missing: 3,
	missing_inactive: 1,
	last_success_at: "2026-12-29T09:00:00Z",
	last_error: null,
};

const OUS = [
	{ id: "o1", path: ["Servers"] },
	{ id: "o2", path: ["Servers", "Web"] },
	{ id: "o3", path: ["Clients"] },
];
const PLAN = {
	groups: [
		{
			ou_id: "o2",
			path: ["Servers", "Web"],
			name: "Web",
			group_id: "",
			deleted: false,
			hosts: [{ id: "h1", name: "web-a" }],
			new_hosts: 1,
		},
	],
	outside: [{ id: "h2", name: "db-a" }],
	moved: [],
};

const show = (element) =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<MemoryRouter>{element}</MemoryRouter>
		</QueryClientProvider>,
	);
const fill = (label, value) =>
	fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name) => fireEvent.click(screen.getByRole("button", { name }));

describe("Active Directory", () => {
	let computers;
	let groups;
	const status = (data) =>
		vi.spyOn(activeDirectoryAPI, "status").mockResolvedValue({ data });
	const host = (data) =>
		vi.spyOn(activeDirectoryAPI, "host").mockResolvedValue({
			data: { connected: true, mode: "auto", candidates: [], ...data },
		});
	beforeEach(() => {
		auth.allowed = true;
		localStorage.clear();
		status(STATUS);
		groups = vi
			.spyOn(activeDirectoryAPI, "groups")
			.mockResolvedValue({ data: { ou_id: null, ous: OUS, plan: null } });
		computers = vi
			.spyOn(activeDirectoryAPI, "computers")
			.mockResolvedValue({ data: { items: [WEB], total: 1 } });
	});

	it("lists the computers without an agent", async () => {
		show(<ActiveDirectory />);
		expect(await screen.findByText("WEB01")).toBeInTheDocument();
		expect(screen.getByText("Servers / Web")).toBeInTheDocument();
		expect(computers.mock.lastCall[0]).not.toHaveProperty("all");
		fill("Computers to show", "all");
		fireEvent.click(screen.getByLabelText("Show inactive accounts"));
		await waitFor(() =>
			expect(computers.mock.lastCall[0]).toMatchObject({
				all: true,
				inactive: true,
				page: 1,
			}),
		);
	});

	it("exports the filtered list or every computer", async () => {
		const exportCsv = vi
			.spyOn(activeDirectoryAPI, "exportCsv")
			.mockResolvedValue();
		show(<ActiveDirectory />);
		await screen.findByText("WEB01");
		fill("Operating system", "server");
		await waitFor(() =>
			expect(computers.mock.lastCall[0]).toHaveProperty("kind"),
		);
		click("Export CSV");
		await waitFor(() =>
			expect(exportCsv).toHaveBeenLastCalledWith({
				kind: "server",
				sort: "name",
				dir: "asc",
			}),
		);
		click("Export all computers");
		await waitFor(() =>
			expect(exportCsv).toHaveBeenLastCalledWith({ all: true, inactive: true }),
		);
	});

	it("names the hosts when it is not clear which one a computer is", async () => {
		computers.mockResolvedValue({
			data: {
				items: [
					{
						...WEB,
						hosts: [
							{ id: "h1", name: "web-a" },
							{ id: "h2", name: "web-b" },
						],
					},
				],
				total: 1,
			},
		});
		show(<ActiveDirectory />);
		expect(await screen.findByText(/Not clear which host/)).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "web-b" })).toHaveAttribute(
			"href",
			"/inventory/hosts/h2",
		);
	});

	it("shows why the domain could not be read", async () => {
		status({ ...STATUS, last_error: "the account is locked" });
		show(<ActiveDirectory />);
		expect(await screen.findByText(/the account is locked/)).toBeVisible();
	});

	it("connects after the certificate was confirmed", async () => {
		status({ connected: false });
		const save = vi
			.spyOn(activeDirectoryAPI, "saveConnection")
			.mockRejectedValueOnce({
				response: {
					data: {
						certificate: {
							fingerprint: "cd".repeat(32),
							subject: "CN=dc01",
							not_after: "2027-01-01T00:00:00Z",
						},
					},
				},
			})
			.mockResolvedValue({ data: { computers: 1 } });
		show(<ActiveDirectory />);
		fireEvent.click(await screen.findByText("Connect Active Directory"));
		fill("Domain controller", "dc01.ad.lab.test");
		fill("User name", "reader@ad.lab.test");
		fill("Password", "secret");
		click("Connect and save");
		fireEvent.click(await screen.findByLabelText("I trust this certificate"));
		click("Connect and save");
		await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
		expect(save.mock.lastCall[0]).toMatchObject({
			host: "dc01.ad.lab.test",
			port: 636,
			cert_fingerprint: "cd".repeat(32),
		});
	});

	it("asks for the password again when the server changes", async () => {
		show(<ActiveDirectory />);
		fireEvent.click(await screen.findByLabelText("Edit connection"));
		expect(screen.getByLabelText("Password")).not.toBeRequired();
		fill("Domain controller", "dc02.ad.lab.test");
		expect(screen.getByLabelText("Password")).toBeRequired();
	});

	it("hides what needs more rights", async () => {
		auth.allowed = false;
		show(<ActiveDirectory />);
		expect(await screen.findByText("WEB01")).toBeInTheDocument();
		expect(screen.queryByText("Read the domain now")).toBeNull();
		expect(screen.queryByLabelText("Edit connection")).toBeNull();
		expect(screen.queryByText("Set up host groups")).toBeNull();
	});

	it("shows the host groups of a unit before they are made", async () => {
		const save = vi
			.spyOn(activeDirectoryAPI, "setGroups")
			.mockResolvedValue({ data: { ok: true } });
		groups.mockImplementation(async (ou) => ({
			data: { ou_id: null, ous: OUS, plan: ou ? PLAN : null },
		}));
		show(<ActiveDirectory />);
		fireEvent.click(await screen.findByText("Set up host groups"));
		expect(await screen.findByRole("button", { name: "Save" })).toBeDisabled();
		fill("Create groups from the units below", "o1");
		expect(await screen.findByText("web-a")).toBeInTheDocument();
		expect(screen.getByText(/db-a/)).toBeInTheDocument();
		expect(groups).toHaveBeenLastCalledWith("o1");
		expect(save).not.toHaveBeenCalled();
		click("Save");
		await waitFor(() => expect(save).toHaveBeenCalledWith("o1"));
	});

	it("lists moved hosts and turns the host groups off", async () => {
		const save = vi
			.spyOn(activeDirectoryAPI, "setGroups")
			.mockResolvedValue({ data: { ok: true } });
		groups.mockResolvedValue({
			data: {
				ou_id: "o1",
				ous: OUS,
				plan: {
					...PLAN,
					moved: [{ id: "h3", name: "sql-a", group: "SQL", ou: "Web" }],
				},
			},
		});
		show(<ActiveDirectory />);
		expect(await screen.findByText(/1 host has moved/)).toBeInTheDocument();
		click("Edit host groups");
		expect(
			await screen.findByText("sql-a: in the group SQL, now in Web"),
		).toBeInTheDocument();
		click("Turn off");
		await waitFor(() => expect(save).toHaveBeenCalledWith(""));
	});

	it("says so when the unit is gone", async () => {
		groups.mockResolvedValue({
			data: { ou_id: "gone", ous: OUS, plan: null },
		});
		show(<ActiveDirectory />);
		expect(await screen.findByText(/was not found/)).toBeInTheDocument();
	});

	it("shows the account of a host", async () => {
		host({ computer: WEB });
		show(<HostActiveDirectory hostId="h1" hostName="web" />);
		expect(await screen.findByText("Anna Beispiel")).toBeInTheDocument();
		expect(screen.getByText("Intranet")).toBeInTheDocument();
	});

	it("shows nothing on a host without a connection", async () => {
		const get = host({ connected: false });
		const { container } = show(
			<>
				<HostActiveDirectory hostId="h1" hostName="web" />
				<AdSummary hostId="h1" />
			</>,
		);
		await waitFor(() => expect(get).toHaveBeenCalled());
		expect(container).toBeEmptyDOMElement();
	});

	it("lets the user choose when the name is not clear", async () => {
		host({ computer: null, candidates: [WEB] });
		const save = vi
			.spyOn(activeDirectoryAPI, "setHost")
			.mockResolvedValue({ data: {} });
		show(<HostActiveDirectory hostId="h1" hostName="web" />);
		expect(await screen.findByText(/fits more than one/)).toBeInTheDocument();
		click("Choose the computer account");
		fireEvent.click(await screen.findByLabelText(/web01.ad.lab.test/));
		click("Save");
		await waitFor(() =>
			expect(save).toHaveBeenCalledWith("h1", {
				mode: "computer",
				computer_id: "c1",
			}),
		);
	});
});
