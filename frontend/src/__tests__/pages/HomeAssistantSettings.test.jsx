import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import HomeAssistantSettings from "../../pages/settings/HomeAssistantSettings";
import { homeAssistantAPI } from "../../utils/api";
import { patchingAPI } from "../../utils/patchingApi";

const auth = vi.hoisted(() => ({ patching: true }));
vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({ canManagePatching: () => auth.patching }),
}));
vi.mock("../../contexts/ToastContext", () => ({
	useToast: () => ({ error: vi.fn(), success: vi.fn() }),
}));

const SAVED = {
	enabled: true,
	host: "ha.lan",
	port: 1883,
	use_tls: false,
	cert_fingerprint: "",
	username: "patchhaven",
	password_set: true,
	discovery_prefix: "homeassistant",
	allow_install: false,
	snapshot_keep_days: null,
	snapshot_optional: false,
	connected: true,
	last_error: null,
};

const renderPage = (settings = SAVED) => {
	vi.spyOn(homeAssistantAPI, "getSettings").mockResolvedValue({
		data: settings,
	});
	return render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<HomeAssistantSettings />
		</QueryClientProvider>,
	);
};

describe("HomeAssistantSettings", () => {
	let update;
	beforeEach(() => {
		auth.patching = true;
		vi.spyOn(patchingAPI, "getHypervisors").mockResolvedValue([]);
		update = vi
			.spyOn(homeAssistantAPI, "updateSettings")
			.mockResolvedValue({ data: SAVED });
	});
	afterEach(() => vi.restoreAllMocks());

	it("saves changes and keeps the password", async () => {
		renderPage();
		expect(await screen.findByText("Connected to the broker")).toBeVisible();
		expect(screen.getByLabelText("Password").placeholder).toBe("Unchanged");
		fireEvent.click(screen.getByLabelText(/Allow Home Assistant to install/));
		fireEvent.click(screen.getByText("Connect and save"));
		await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
		expect(update.mock.calls[0][0]).toMatchObject({
			host: "ha.lan",
			port: 1883,
			password: "",
			allow_install: true,
			snapshot_keep_days: null,
		});
	});

	it("shows why the connection is down", async () => {
		renderPage({ ...SAVED, connected: false, last_error: "not Authorized" });
		expect(
			await screen.findByText("Not connected: not Authorized"),
		).toBeVisible();
	});

	it("switches the port with TLS and asks to confirm the certificate", async () => {
		const fingerprint = "ab".repeat(32);
		renderPage();
		fireEvent.click(await screen.findByLabelText(/Encrypt the connection/));
		expect(screen.getByLabelText("Port").value).toBe("8883");
		expect(screen.getByLabelText("Password").placeholder).toBe("");
		update.mockRejectedValueOnce({
			response: {
				data: {
					certificate: {
						fingerprint,
						subject: "CN=ha",
						not_after: "2030-01-01T00:00:00Z",
					},
				},
			},
		});
		fireEvent.click(screen.getByText("Connect and save"));
		fireEvent.click(await screen.findByLabelText("I trust this certificate"));
		fireEvent.click(screen.getByText("Connect and save"));
		await waitFor(() => expect(update).toHaveBeenCalledTimes(2));
		expect(update.mock.calls[1][0].cert_fingerprint).toBe(fingerprint);
	});

	it("needs the patching permission to allow installing", async () => {
		auth.patching = false;
		renderPage();
		expect(
			await screen.findByLabelText(/Allow Home Assistant to install/),
		).toBeDisabled();
	});
});
