// Builds the scrape job for prometheus.yml. Agents report about once an hour,
// so a longer scrape interval than the Prometheus default loses nothing.
export function buildScrapeConfig(
	server_url,
	key = "YOUR_API_KEY",
	secret = "YOUR_API_SECRET",
) {
	const url = new URL(server_url);
	const base_path = url.pathname.replace(/\/+$/, "");
	return `scrape_configs:
  - job_name: patchhaven
    scheme: ${url.protocol.replace(":", "")}
    metrics_path: ${base_path}/api/v1/prometheus/metrics
    scrape_interval: 1m
    basic_auth:
      username: ${key}
      password: ${secret}
    static_configs:
      - targets: ["${url.host || "patchhaven.example.com"}"]
`;
}
