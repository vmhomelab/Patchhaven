export const getRemoteAccessTabs = ({
	isWindowsHost,
	canUseRemoteAccess,
	canUseRemoteActions,
	canReboot,
	hasConsole,
}) => ({
	console: Boolean(canUseRemoteAccess && hasConsole),
	terminal: canUseRemoteAccess,
	rdp: isWindowsHost && canUseRemoteAccess,
	actions: isWindowsHost ? Boolean(canUseRemoteActions) : Boolean(canReboot),
});
