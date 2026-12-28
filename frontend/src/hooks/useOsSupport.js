import { useQuery } from "@tanstack/react-query";
import { adminHostsAPI } from "../utils/api";

/**
 * Until when the operating systems of the hosts get security updates. `hosts`
 * maps a host id to its support and leaves out hosts whose end is not known.
 */
export const useOsSupport = () => {
	const { data } = useQuery({
		queryKey: ["hosts-os-support"],
		queryFn: () => adminHostsAPI.osSupport().then((res) => res.data),
		staleTime: 5 * 60 * 1000,
		refetchOnWindowFocus: false,
	});
	return { warnDays: data?.warn_days ?? 0, hosts: data?.hosts ?? {} };
};
