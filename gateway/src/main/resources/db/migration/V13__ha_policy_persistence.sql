CREATE TABLE IF NOT EXISTS runtime_policies (
    policy_id VARCHAR(128) PRIMARY KEY,
    policy_type VARCHAR(64) NOT NULL,
    target_pattern VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at_iso VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS waf_rules_persistent (
    ban_id VARCHAR(128) PRIMARY KEY,
    ip_or_cidr VARCHAR(128) NOT NULL,
    reason TEXT NOT NULL,
    incident_id VARCHAR(128),
    active BOOLEAN NOT NULL,
    updated_at_iso VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_control_state (
    control_key VARCHAR(64) PRIMARY KEY,
    enforcement_mode VARCHAR(32) NOT NULL,
    updated_by VARCHAR(255) NOT NULL,
    reason TEXT,
    updated_at_iso VARCHAR(64) NOT NULL
);
