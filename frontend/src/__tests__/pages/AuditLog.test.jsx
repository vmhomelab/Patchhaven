import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AuditLog from "../../pages/settings/AuditLog";
import { auditLogAPI } from "../../utils/api";
import {
	auditDetails,
	auditEventLabel,
	auditTarget,
} from "../../utils/auditLog";

const ENTRY = {
	id: "1",
	event: "host_renamed",
	success: true,
	created_at: "2026-12-28T10:00:00Z",
	ip_address: "10.0.0.5",
	user_id: "u1",
	user_name: "anna",
	target_name: "db01",
	details: { changes: { friendly_name: { from: "db01", to: "db02" } } },
};

describe("AuditLog", () => {
	beforeEach(() => {
		vi.spyOn(auditLogAPI, "filters").mockResolvedValue({
			data: { users: ["anna"], events: ["host_renamed"] },
		});
		vi.spyOn(auditLogAPI, "list").mockResolvedValue({
			data: { entries: [ENTRY], total: 120 },
		});
		render(
			<QueryClientProvider
				client={
					new QueryClient({ defaultOptions: { queries: { retry: false } } })
				}
			>
				<AuditLog />
			</QueryClientProvider>,
		);
	});

	it("shows who changed what", async () => {
		expect(await screen.findByText("db01 → db02")).toBeInTheDocument();
		expect(screen.getByText("10.0.0.5")).toBeInTheDocument();
		expect(screen.getByText("db01")).toBeInTheDocument();
		expect(screen.getByText(/1 to 1 of 120/)).toBeInTheDocument();
	});

	it("goes back to the first page when a filter changes", async () => {
		await screen.findByText("db01 → db02");
		fireEvent.click(screen.getByRole("button", { name: "Older entries" }));
		await waitFor(() =>
			expect(auditLogAPI.list).toHaveBeenLastCalledWith(
				expect.objectContaining({ offset: 50 }),
			),
		);
		fireEvent.change(screen.getByRole("combobox", { name: "User" }), {
			target: { value: "anna" },
		});
		await waitFor(() =>
			expect(auditLogAPI.list).toHaveBeenLastCalledWith(
				expect.objectContaining({ offset: 0, user: "anna" }),
			),
		);
	});
});

describe("audit log texts", () => {
	it("names events", () => {
		expect(auditEventLabel("tfa_disabled")).toBe("2FA disabled");
		expect(auditEventLabel("host_group_created")).toBe("Host group created");
	});

	it("lists changes without secrets, ids and repetitions", () => {
		const entry = {
			target_name: "db01",
			details: {
				host_id: "x",
				host_name: "db01",
				enabled: true,
				changes: {
					docker_enabled: { from: false, to: true },
					oidc_client_secret: {},
					rdp: true,
				},
			},
		};
		expect(auditDetails(entry)).toEqual([
			{ label: "Docker enabled", text: "off → on" },
			{ label: "Oidc client secret", text: "changed" },
			{ label: "Rdp", text: "on" },
			{ label: "Enabled", text: "on" },
		]);
		expect(auditDetails({ details: null })).toEqual([]);
	});

	it("counts when there are several targets", () => {
		expect(auditTarget({ details: { count: 3 } })).toBe("3 items");
		expect(auditTarget({ details: null })).toBe("");
	});
});
