import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { OsSupportBadge, OsSupportText } from "../../components/host/OsSupport";

vi.mock("../../utils/api", () => ({ formatDateOnly: (d) => d }));

const ubuntu = {
	name: "Ubuntu 22.04",
	ends_on: "2027-06-01",
	days_left: 155,
	ended: false,
	extended_name: "Expanded Security Maintenance",
	extended_until: "2032-04-21",
};
const centos = {
	name: "CentOS Linux 7",
	ends_on: "2024-06-30",
	days_left: -911,
	ended: true,
};

describe("OsSupportBadge", () => {
	it("warns only within the configured days", () => {
		const { container, rerender } = render(
			<OsSupportBadge support={ubuntu} warnDays={154} />,
		);
		expect(container).toBeEmptyDOMElement();
		rerender(<OsSupportBadge support={ubuntu} warnDays={155} />);
		expect(screen.getByText("Support until 2027-06-01")).toBeInTheDocument();
	});

	it("marks an ended release and skips an unknown one", () => {
		const { container, rerender } = render(
			<OsSupportBadge support={centos} warnDays={0} />,
		);
		expect(screen.getByText("Out of support")).toBeInTheDocument();
		rerender(<OsSupportBadge support={undefined} warnDays={180} />);
		expect(container).toBeEmptyDOMElement();
	});
});

describe("OsSupportText", () => {
	it("always names the end, and extended support only when it matters", () => {
		const { rerender } = render(
			<OsSupportText support={ubuntu} warnDays={30} />,
		);
		expect(
			screen.getByText("Security updates until 2027-06-01"),
		).toBeInTheDocument();
		expect(screen.queryByText(/Expanded/)).not.toBeInTheDocument();
		rerender(<OsSupportText support={ubuntu} warnDays={180} />);
		expect(screen.getByText(/runs until 2032-04-21/)).toBeInTheDocument();
	});

	it("handles an end on an unknown day", () => {
		render(
			<OsSupportText
				support={{ name: "X", days_left: -1, ended: true }}
				warnDays={180}
			/>,
		);
		expect(
			screen.getByText("No security updates any more"),
		).toBeInTheDocument();
	});
});
