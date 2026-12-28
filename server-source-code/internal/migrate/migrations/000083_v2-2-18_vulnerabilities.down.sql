DROP TABLE IF EXISTS host_vulnerability_checks;
DROP TABLE IF EXISTS host_vulnerabilities;
DROP TABLE IF EXISTS vuln_cves;
DROP TABLE IF EXISTS vuln_source_packages;
DROP TABLE IF EXISTS vuln_ranges;
DROP TABLE IF EXISTS vuln_advisories;
DROP TABLE IF EXISTS vuln_feeds;
DROP TABLE IF EXISTS vuln_settings;
ALTER TABLE host_packages
    DROP COLUMN IF EXISTS source_version,
    DROP COLUMN IF EXISTS source_name;
