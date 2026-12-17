-- Tenant-wide network exposure scan: Known Networks and per-resource findings.
CREATE TABLE IF NOT EXISTS known_networks (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    cidrs_json TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'internal',
    owner TEXT,
    notes TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_exposure_findings (
    resource_id TEXT PRIMARY KEY NOT NULL,
    subscription_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    name TEXT NOT NULL,
    verdict TEXT NOT NULL,
    outcome TEXT NOT NULL,
    result_json TEXT NOT NULL,
    evaluated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_net_exp_sub ON network_exposure_findings(subscription_id);
CREATE INDEX IF NOT EXISTS idx_net_exp_verdict ON network_exposure_findings(verdict);
