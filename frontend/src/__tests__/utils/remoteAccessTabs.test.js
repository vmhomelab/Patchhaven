import { describe, expect, it } from "vitest";
import { getRemoteAccessTabs } from "../../utils/remoteAccessTabs";

describe("getRemoteAccessTabs", () => {
	it("hides Terminal and RDP from users without can_use_remote_access", () => {
		expect(
			getRemoteAccessTabs({ isWindowsHost: true, canUseRemoteAccess: false }),
		).toEqual({
			console: false,
			terminal: false,
			rdp: false,
			actions: false,
		});
	});

	it("shows Terminal on any host and RDP only on Windows hosts", () => {
		expect(
			getRemoteAccessTabs({ isWindowsHost: false, canUseRemoteAccess: true }),
		).toEqual({ console: false, terminal: true, rdp: false, actions: false });
		expect(
			getRemoteAccessTabs({ isWindowsHost: true, canUseRemoteAccess: true }),
		).toEqual({ console: false, terminal: true, rdp: true, actions: false });
	});

	it("shows Windows actions only on Windows hosts and with a permission for one", () => {
		const actions = (isWindowsHost, canUseRemoteActions) =>
			getRemoteAccessTabs({
				isWindowsHost,
				canUseRemoteAccess: false,
				canUseRemoteActions,
			}).actions;
		expect(actions(true, true)).toBe(true);
		expect(actions(true, false)).toBe(false);
		expect(actions(false, true)).toBe(false);
	});

	it("shows Remote Actions on other hosts to those who may reboot them", () => {
		expect(
			getRemoteAccessTabs({
				isWindowsHost: false,
				canUseRemoteAccess: false,
				canUseRemoteActions: true,
				canReboot: true,
			}).actions,
		).toBe(true);
	});

	it("shows the console once there is a connection that offers one", () => {
		const shown = (canUseRemoteAccess, ...kinds) =>
			getRemoteAccessTabs({
				canUseRemoteAccess,
				hypervisors: kinds.map((kind) => ({ kind })),
			}).console;
		expect(shown(true)).toBe(false);
		expect(shown(true, "contabo")).toBe(false);
		expect(shown(true, "contabo", "proxmox")).toBe(true);
		expect(shown(true, "vsphere")).toBe(true);
		expect(shown(false, "proxmox")).toBe(false);
	});
});
