-- Scan reports, findings and the Security Hub snapshot (expand only).
--
-- Reads of an empty schema are "not scanned". Writers of a scan stay outside this migration.
-- `min_binary_schema` is unchanged: nothing older was removed.

CREATE TABLE scan_reports (
    id               uuid PRIMARY KEY,
    component_id     uuid        NOT NULL REFERENCES components (id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('vulnerability', 'sbom')),
    status           text        NOT NULL,
    is_current       boolean     NOT NULL DEFAULT false,
    finished_at      timestamptz,
    body             jsonb       NOT NULL
);

-- At most one current report per component and kind. Older reports of the same pair stay.
CREATE UNIQUE INDEX uq_scan_reports_one_current
    ON scan_reports (component_id, kind)
    WHERE is_current;

CREATE TABLE findings (
    report_id       uuid NOT NULL REFERENCES scan_reports (id) ON DELETE CASCADE,
    vuln_id         text NOT NULL CHECK (vuln_id <> '' AND length(vuln_id) <= 64),
    package         text NOT NULL,
    package_version text NOT NULL,
    fixed_version   text,
    severity        text NOT NULL,
    cvss            real,
    title           text,
    PRIMARY KEY (report_id, vuln_id, package, package_version)
);

CREATE INDEX ix_findings_vuln_id ON findings (vuln_id);

CREATE TABLE component_security_state (
    component_id uuid PRIMARY KEY REFERENCES components (id) ON DELETE CASCADE,
    report_id    uuid REFERENCES scan_reports (id) ON DELETE SET NULL,
    scan_status  text,
    summary      jsonb       NOT NULL,
    scanned_at   timestamptz,
    quarantine   text        NOT NULL DEFAULT 'none',
    released_by  uuid,
    released_at  timestamptz
);

CREATE INDEX ix_component_security_scanned_at
    ON component_security_state (scanned_at);

-- One row, replaced by `refresh_stats`. Absent means the hub has never been refreshed.
CREATE TABLE security_stats (
    singleton                boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    computed_at              timestamptz NOT NULL,
    components_by_severity   bigint[]    NOT NULL,
    findings_by_severity     bigint[]    NOT NULL,
    top_components           jsonb       NOT NULL,
    top_vulns                jsonb       NOT NULL
);
