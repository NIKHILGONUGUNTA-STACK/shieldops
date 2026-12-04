package com.aegis.gateway.policycontrol;

import jakarta.annotation.PostConstruct;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Repository
public class PersistentPolicyRepository {

    public record RuntimePolicyRecord(
        String policyId,
        String policyType,
        String targetPattern,
        String status,
        String payloadJson,
        String updatedAtIso
    ) {}

    public record PersistentWafRuleRecord(
        String banId,
        String ipOrCidr,
        String reason,
        String incidentId,
        boolean active,
        String updatedAtIso
    ) {}

    public record KillSwitchStateRecord(
        String enforcementMode,
        String updatedBy,
        String reason,
        String updatedAtIso
    ) {}

    private static final RowMapper<RuntimePolicyRecord> POLICY_MAPPER = (rs, i) -> new RuntimePolicyRecord(
        rs.getString("policy_id"),
        rs.getString("policy_type"),
        rs.getString("target_pattern"),
        rs.getString("status"),
        rs.getString("payload_json"),
        rs.getString("updated_at_iso")
    );

    private static final RowMapper<PersistentWafRuleRecord> WAF_MAPPER = (rs, i) -> new PersistentWafRuleRecord(
        rs.getString("ban_id"),
        rs.getString("ip_or_cidr"),
        rs.getString("reason"),
        rs.getString("incident_id"),
        rs.getBoolean("active"),
        rs.getString("updated_at_iso")
    );

    private static final RowMapper<KillSwitchStateRecord> KILLSWITCH_MAPPER = (rs, i) -> new KillSwitchStateRecord(
        rs.getString("enforcement_mode"),
        rs.getString("updated_by"),
        rs.getString("reason"),
        rs.getString("updated_at_iso")
    );

    private final JdbcTemplate jdbcTemplate;

    public PersistentPolicyRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @PostConstruct
    public void ensureSchema() {
        jdbcTemplate.execute(
            "CREATE TABLE IF NOT EXISTS runtime_policies (" +
                "policy_id VARCHAR(128) PRIMARY KEY, " +
                "policy_type VARCHAR(64) NOT NULL, " +
                "target_pattern VARCHAR(255) NOT NULL, " +
                "status VARCHAR(32) NOT NULL, " +
                "payload_json TEXT NOT NULL, " +
                "updated_at_iso VARCHAR(64) NOT NULL)"
        );
        jdbcTemplate.execute(
            "CREATE TABLE IF NOT EXISTS waf_rules_persistent (" +
                "ban_id VARCHAR(128) PRIMARY KEY, " +
                "ip_or_cidr VARCHAR(128) NOT NULL, " +
                "reason TEXT NOT NULL, " +
                "incident_id VARCHAR(128), " +
                "active BOOLEAN NOT NULL, " +
                "updated_at_iso VARCHAR(64) NOT NULL)"
        );
        jdbcTemplate.execute(
            "CREATE TABLE IF NOT EXISTS policy_control_state (" +
                "control_key VARCHAR(64) PRIMARY KEY, " +
                "enforcement_mode VARCHAR(32) NOT NULL, " +
                "updated_by VARCHAR(255) NOT NULL, " +
                "reason TEXT, " +
                "updated_at_iso VARCHAR(64) NOT NULL)"
        );
    }

    public void upsertRuntimePolicy(RuntimePolicyRecord record) {
        int updated = jdbcTemplate.update(
            "UPDATE runtime_policies SET policy_type = ?, target_pattern = ?, status = ?, payload_json = ?, updated_at_iso = ? WHERE policy_id = ?",
            record.policyType(), record.targetPattern(), record.status(), record.payloadJson(), record.updatedAtIso(), record.policyId()
        );
        if (updated == 0) {
            jdbcTemplate.update(
                "INSERT INTO runtime_policies (policy_id, policy_type, target_pattern, status, payload_json, updated_at_iso) VALUES (?, ?, ?, ?, ?, ?)",
                record.policyId(), record.policyType(), record.targetPattern(), record.status(), record.payloadJson(), record.updatedAtIso()
            );
        }
    }

    public List<RuntimePolicyRecord> findAllRuntimePolicies() {
        return jdbcTemplate.query(
            "SELECT policy_id, policy_type, target_pattern, status, payload_json, updated_at_iso FROM runtime_policies ORDER BY updated_at_iso DESC",
            POLICY_MAPPER
        );
    }

    public int updateRuntimePolicyStatus(String policyId, String status) {
        return jdbcTemplate.update(
            "UPDATE runtime_policies SET status = ?, updated_at_iso = ? WHERE policy_id = ?",
            status, Instant.now().toString(), policyId
        );
    }

    public void upsertWafBan(PersistentWafRuleRecord record) {
        int updated = jdbcTemplate.update(
            "UPDATE waf_rules_persistent SET ip_or_cidr = ?, reason = ?, incident_id = ?, active = ?, updated_at_iso = ? WHERE ban_id = ?",
            record.ipOrCidr(), record.reason(), record.incidentId(), record.active(), record.updatedAtIso(), record.banId()
        );
        if (updated == 0) {
            jdbcTemplate.update(
                "INSERT INTO waf_rules_persistent (ban_id, ip_or_cidr, reason, incident_id, active, updated_at_iso) VALUES (?, ?, ?, ?, ?, ?)",
                record.banId(), record.ipOrCidr(), record.reason(), record.incidentId(), record.active(), record.updatedAtIso()
            );
        }
    }

    public List<PersistentWafRuleRecord> findAllWafBans() {
        return jdbcTemplate.query(
            "SELECT ban_id, ip_or_cidr, reason, incident_id, active, updated_at_iso FROM waf_rules_persistent ORDER BY updated_at_iso DESC",
            WAF_MAPPER
        );
    }

    public int deactivateWafBan(String banId) {
        return jdbcTemplate.update(
            "UPDATE waf_rules_persistent SET active = FALSE, updated_at_iso = ? WHERE ban_id = ?",
            Instant.now().toString(), banId
        );
    }

    public Optional<KillSwitchStateRecord> getKillSwitchState() {
        List<KillSwitchStateRecord> rows = jdbcTemplate.query(
            "SELECT enforcement_mode, updated_by, reason, updated_at_iso FROM policy_control_state WHERE control_key = 'GLOBAL'",
            KILLSWITCH_MAPPER
        );
        return rows.stream().findFirst();
    }

    public void saveKillSwitchState(String mode, String updatedBy, String reason) {
        String now = Instant.now().toString();
        int updated = jdbcTemplate.update(
            "UPDATE policy_control_state SET enforcement_mode = ?, updated_by = ?, reason = ?, updated_at_iso = ? WHERE control_key = 'GLOBAL'",
            mode, updatedBy, reason, now
        );
        if (updated == 0) {
            jdbcTemplate.update(
                "INSERT INTO policy_control_state (control_key, enforcement_mode, updated_by, reason, updated_at_iso) VALUES ('GLOBAL', ?, ?, ?, ?)",
                mode, updatedBy, reason, now
            );
        }
    }
}
