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

	it("shows the console to users who may use remote access", () => {
		const shown = (canUseRemoteAccess, hasConsole) =>
			getRemoteAccessTabs({ canUseRemoteAccess, hasConsole }).console;
		expect(shown(true, true)).toBe(true);
		expect(shown(true, false)).toBe(false);
		expect(shown(false, true)).toBe(false);
	});
});
