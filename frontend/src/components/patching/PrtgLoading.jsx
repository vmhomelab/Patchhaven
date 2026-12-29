import { Muted } from "./TabParts";

// A large PRTG takes minutes to list its devices, so the server reads the list in the background.
export const pollWhileLoading = (query) =>
	query.state.data?.loading ? 3000 : false;

export const DevicesLoading = () => (
	<Muted>
		Loading the devices from PRTG. With many devices this can take up to 2
		minutes.
	</Muted>
);
