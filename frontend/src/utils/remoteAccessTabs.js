export const getRemoteAccessTabs = ({
	isWindowsHost,
	canUseRemoteAccess,
	canUseRemoteActions,
	canReboot,
	hypervisors = [],
}) => ({
	// Contabo has no API for it.
	console:
		Boolean(canUseRemoteAccess) &&
		hypervisors.some(({ kind }) => kind !== "contabo"),
	terminal: canUseRemoteAccess,
	rdp: isWindowsHost && canUseRemoteAccess,
	actions: isWindowsHost ? Boolean(canUseRemoteActions) : Boolean(canReboot),
});
