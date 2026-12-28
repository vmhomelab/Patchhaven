import { describe, expect, it } from "vitest";
import { buildScrapeConfig } from "../../utils/prometheusConfig";

describe("buildScrapeConfig", () => {
	it("splits the server URL into scheme, target and path", () => {
		const config = buildScrapeConfig(
			"https://patch.example.com:8443",
			"k",
			"s",
		);
		expect(config).toContain("scheme: https\n");
		expect(config).toContain('targets: ["patch.example.com:8443"]');
		expect(config).toContain("metrics_path: /api/v1/prometheus/metrics\n");
		expect(config).toContain("username: k\n");
		expect(config).toContain("password: s\n");
	});

	it("keeps a path prefix and drops the trailing slash", () => {
		const config = buildScrapeConfig("http://10.0.0.5/patch/");
		expect(config).toContain("scheme: http\n");
		expect(config).toContain(
			"metrics_path: /patch/api/v1/prometheus/metrics\n",
		);
	});
});
