import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import HostVulnerabilities from "../../components/vulnerabilities/HostVulnerabilities";
import Vulnerabilities from "../../pages/Vulnerabilities";
import { vulnerabilitiesAPI } from "../../utils/api";
import { advisoryUrl, fixLabel } from "../../utils/vulnerabilities";

const auth = vi.hoisted(() => ({ canManageSettings: true }));
vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({ canManageSettings: () => auth.canManageSettings }),
}));
const toast = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn() }));
vi.mock("../../contexts/ToastContext", () => ({ useToast: () => toast }));

const COUNTS = {
	total: 12,
	critical: 1,
	high: 2,
	medium: 4,
	low: 3,
	unknown: 2,
	fixable: 9,
};
const SUMMARY = {
	enabled: true,
	running: false,
	last_success_at: "2026-12-28T05:30:00Z",
	last_error: null,
	counts: COUNTS,
	affected_hosts: 3,
};
const ITEM = {
	cve: "CVE-2026-0001",
	severity: "critical",
	cvss: 9.8,
	summary: "Remote code execution",
	published_at: "2026-01-02T00:00:00Z",
	first_seen_at: "2026-01-03T00:00:00Z",
	packages: ["openssl"],
	hosts: 2,
	fixable_hosts: 1,
};
const HOST = {
	host_id: "h1",
	host_name: "web-01",
	os_type: "Debian",
	os_version: "12",
	status: "ok",
	incomplete: false,
	checked_at: "2026-12-28T05:30:00Z",
	counts: COUNTS,
};
const OCCURRENCE = {
	host_id: "h1",
	host_name: "web-01",
	package: "openssl",
	packages: ["libssl3"],
	installed_version: "3.0.15",
	fixed_version: "3.0.16",
	fix_note: "",
	restart_fixes: false,
	advisory: "DSA-1",
};

const show = (ui, url = "/vulnerabilities") =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<MemoryRouter initialEntries={[url]}>{ui}</MemoryRouter>
		</QueryClientProvider>,
	);

describe("Vulnerabilities", () => {
	let list;
	let summary;
	beforeEach(() => {
		vi.restoreAllMocks();
		auth.canManageSettings = true;
		localStorage.clear();
		summary = vi
			.spyOn(vulnerabilitiesAPI, "summary")
			.mockResolvedValue({ data: SUMMARY });
		list = vi
			.spyOn(vulnerabilitiesAPI, "list")
			.mockResolvedValue({ data: { items: [ITEM], total: 1 } });
		vi.spyOn(vulnerabilitiesAPI, "occurrences").mockResolvedValue({
			data: { items: [OCCURRENCE] },
		});
	});

	it("lists the worst first and shows the hosts of a CVE", async () => {
		show(<Vulnerabilities />);
		const row = (await screen.findAllByText("CVE-2026-0001"))[1].closest("tr");
		expect(row).toHaveTextContent("Critical9.8");
		expect(row).toHaveTextContent("For 1 of 2 hosts");
		expect(list).toHaveBeenCalledTimes(1);
		expect(list).toHaveBeenCalledWith(
			expect.objectContaining({ sort: "severity", dir: "desc", page: 1 }),
		);
		fireEvent.click(
			screen.getAllByLabelText("Details of CVE-2026-0001").at(-1),
		);
		const host = (await screen.findAllByText("web-01"))[0];
		expect(host).toHaveAttribute("href", "/hosts/h1?tab=vulnerabilities");
		expect(screen.getAllByText("3.0.16")[0]).toBeInTheDocument();
	});

	it("filters by severity from the tiles and by fix", async () => {
		show(<Vulnerabilities />);
		await screen.findAllByText("CVE-2026-0001");
		fireEvent.click(screen.getByRole("button", { name: "High 2" }));
		await waitFor(() =>
			expect(list).toHaveBeenLastCalledWith(
				expect.objectContaining({ severity: "high" }),
			),
		);
		fireEvent.change(screen.getByLabelText("Fix"), {
			target: { value: "none" },
		});
		await waitFor(() =>
			expect(list).toHaveBeenLastCalledWith(
				expect.objectContaining({ severity: "high", fix: "none" }),
			),
		);
	});

	it("names hosts that could not be checked", async () => {
		vi.spyOn(vulnerabilitiesAPI, "hosts").mockResolvedValue({
			data: {
				items: [
					HOST,
					{ ...HOST, host_id: "h2", host_name: "old", incomplete: true },
					{
						...HOST,
						host_id: "h3",
						os_type: "Arch Linux",
						os_version: "rolling",
						status: "unsupported",
					},
					{ ...HOST, host_id: "h4", status: null },
				],
				total: 4,
			},
		});
		show(<Vulnerabilities />, "/vulnerabilities?tab=hosts");
		expect(await screen.findByText(/Incomplete until/)).toBeInTheDocument();
		expect(
			screen.getByText(/no list of vulnerabilities for Arch Linux rolling/),
		).toBeInTheDocument();
		expect(screen.getByText("Not checked yet.")).toBeInTheDocument();
	});

	it("shows a failed check and starts another", async () => {
		summary.mockResolvedValue({
			data: { ...SUMMARY, last_error: "Debian: HTTP 503" },
		});
		const sync = vi.spyOn(vulnerabilitiesAPI, "sync").mockResolvedValue({});
		show(<Vulnerabilities />);
		expect(await screen.findByRole("status")).toHaveTextContent(
			"Debian: HTTP 503",
		);
		fireEvent.click(screen.getByRole("button", { name: "Check now" }));
		await waitFor(() => expect(sync).toHaveBeenCalled());
	});

	it("can be switched on by those who manage settings only", async () => {
		summary.mockResolvedValue({ data: { ...SUMMARY, enabled: false } });
		const set = vi
			.spyOn(vulnerabilitiesAPI, "setEnabled")
			.mockResolvedValue({});
		const { unmount } = show(<Vulnerabilities />);
		expect(await screen.findByText(/switched off/)).toBeInTheDocument();
		expect(list).not.toHaveBeenCalled();
		fireEvent.click(screen.getByLabelText("Check daily"));
		await waitFor(() => expect(set).toHaveBeenCalledWith(true));
		unmount();
		auth.canManageSettings = false;
		show(<Vulnerabilities />);
		expect(await screen.findByText(/switched off/)).toBeInTheDocument();
		expect(screen.queryByLabelText("Check daily")).not.toBeInTheDocument();
	});

	it("lists one host on its page", async () => {
		vi.spyOn(vulnerabilitiesAPI, "host").mockResolvedValue({ data: HOST });
		show(<HostVulnerabilities hostId="h1" />);
		expect(await screen.findByText(/12 open, 1 of them/)).toBeInTheDocument();
		await screen.findAllByText("CVE-2026-0001");
		expect(list).toHaveBeenCalledWith(expect.objectContaining({ host: "h1" }));
		expect(screen.queryByText("Hosts")).not.toBeInTheDocument();
	});
});

describe("labels and links", () => {
	it.each([
		[{ fixed_version: null, fix_note: "" }, "No fix yet"],
		[{ fixed_version: "2", fix_note: "" }, "2"],
		[{ fixed_version: "10.0.1", fix_note: "KB5070002" }, "KB5070002"],
		[{ fixed_version: "2", fix_note: "Ubuntu Pro" }, "2 (needs Ubuntu Pro)"],
		[
			{ fixed_version: "2", fix_note: "", restart_fixes: true },
			"Installed, restart the host",
		],
	])("%o", (occurrence, label) => {
		expect(fixLabel(occurrence)).toBe(label);
	});

	it.each([
		["USN-7000-1", "https://ubuntu.com/security/notices/USN-7000-1"],
		[
			"DEBIAN-CVE-2026-0001",
			"https://security-tracker.debian.org/tracker/CVE-2026-0001",
		],
		["DLA-1-1", "https://security-tracker.debian.org/tracker/DLA-1-1"],
		["ALSA-2026:1", "https://osv.dev/vulnerability/ALSA-2026%3A1"],
	])("%s", (name, url) => {
		expect(advisoryUrl(name)).toBe(url);
	});
});
