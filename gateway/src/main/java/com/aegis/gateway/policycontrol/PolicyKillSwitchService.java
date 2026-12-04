package com.aegis.gateway.policycontrol;

import com.aegis.gateway.audit.AuditLedgerService;
import com.aegis.gateway.soar.DynamicWafService;
import com.aegis.gateway.soar.WafBanRule;
import com.aegis.gateway.workflow.WorkflowStateService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Persistent HA Policy Store & Canary Kill-Switch service.
 * Hydrates runtime policies and kill-switch state from PostgreSQL/H2 on startup,
 * broadcasts sync events via Redis Pub/Sub, and supports instant SHADOW_AUDIT_ONLY failover
 * and per-rule rollback.
 */
@Service
public class PolicyKillSwitchService {

    private static final Logger log = LoggerFactory.getLogger(PolicyKillSwitchService.class);
    public static final String REDIS_SYNC_CHANNEL = "aegis:policy:sync";
    public static final String MODE_ENFORCING = "ENFORCING";
    public static final String MODE_SHADOW = "SHADOW_AUDIT_ONLY";

    private final PersistentPolicyRepository repository;
    private final DynamicWafService dynamicWafService;
    private final WorkflowStateService workflowStateService;
    private final StringRedisTemplate redisTemplate;
    private final AuditLedgerService auditLedgerService;

    private volatile String enforcementMode = MODE_ENFORCING;
    private volatile String updatedBy = "system";
    private volatile String reason = "Default production enforcement";
    private volatile String updatedAtIso = Instant.now().toString();
    private final AtomicLong rollbackCount = new AtomicLong(0);

    public PolicyKillSwitchService(
            PersistentPolicyRepository repository,
            DynamicWafService dynamicWafService,
            WorkflowStateService workflowStateService,
            @Autowired(required = false) StringRedisTemplate redisTemplate,
            @Autowired(required = false) AuditLedgerService auditLedgerService) {
        this.repository = repository;
        this.dynamicWafService = dynamicWafService;
        this.workflowStateService = workflowStateService;
        this.redisTemplate = redisTemplate;
        this.auditLedgerService = auditLedgerService;
    }

    @PostConstruct
    public void hydrateFromPersistentStore() {
        repository.getKillSwitchState().ifPresent(state -> {
            this.enforcementMode = state.enforcementMode();
            this.updatedBy = state.updatedBy();
            this.reason = state.reason();
            this.updatedAtIso = state.updatedAtIso();
        });

        // Hydrate persisted active WAF bans into DynamicWafService cache
        List<PersistentPolicyRepository.PersistentWafRuleRecord> wafRecords = repository.findAllWafBans();
        for (PersistentPolicyRepository.PersistentWafRuleRecord rec : wafRecords) {
            if (rec.active()) {
                boolean alreadyActive = dynamicWafService.getActiveBans().stream()
                    .anyMatch(b -> b.ipOrCidr().equals(rec.ipOrCidr()) && b.active());
                if (!alreadyActive) {
                    dynamicWafService.addBan(rec.ipOrCidr(), rec.reason(), rec.incidentId(), Duration.ofDays(7), "HA_HYDRATED");
                }
            }
        }
        log.info("PolicyKillSwitchService hydrated: mode={}, persistedWafRules={}", enforcementMode, wafRecords.size());
    }

    public boolean isEnforcing() {
        return MODE_ENFORCING.equalsIgnoreCase(enforcementMode);
    }

    public boolean isShadowMode() {
        return MODE_SHADOW.equalsIgnoreCase(enforcementMode);
    }

    public synchronized Map<String, Object> toggleKillSwitch(boolean shadowAuditOnly, String actor, String reasonText) {
        String targetMode = shadowAuditOnly ? MODE_SHADOW : MODE_ENFORCING;
        String cleanActor = actor != null && !actor.isBlank() ? actor : "security-admin";
        String cleanReason = reasonText != null && !reasonText.isBlank()
            ? reasonText
            : (shadowAuditOnly ? "Emergency canary kill-switch activated" : "Restored strict enforcement");

        this.enforcementMode = targetMode;
        this.updatedBy = cleanActor;
        this.reason = cleanReason;
        this.updatedAtIso = Instant.now().toString();

        repository.saveKillSwitchState(targetMode, cleanActor, cleanReason);
        broadcastSync("KILL_SWITCH:" + targetMode);
        recordAudit(cleanActor, "KILL_SWITCH_TOGGLE", "GLOBAL", "Mode=" + targetMode + "; reason=" + cleanReason);

        return getStatus();
    }

    public PersistentPolicyRepository.RuntimePolicyRecord persistRuntimePolicy(
            String policyId,
            String policyType,
            String targetPattern,
            String payloadJson,
            String actor) {
        PersistentPolicyRepository.RuntimePolicyRecord record = new PersistentPolicyRepository.RuntimePolicyRecord(
            policyId,
            policyType != null ? policyType : "WORKFLOW_RULE",
            targetPattern != null ? targetPattern : "/*",
            "ACTIVE",
            payloadJson != null ? payloadJson : "{}",
            Instant.now().toString()
        );
        repository.upsertRuntimePolicy(record);
        broadcastSync("POLICY_UPSERT:" + policyId);
        recordAudit(actor, "POLICY_PERSIST", policyId, "Persisted " + record.policyType() + " for " + record.targetPattern());
        return record;
    }

    public PersistentPolicyRepository.PersistentWafRuleRecord persistWafBan(WafBanRule rule, String actor) {
        PersistentPolicyRepository.PersistentWafRuleRecord record = new PersistentPolicyRepository.PersistentWafRuleRecord(
            rule.id(),
            rule.ipOrCidr(),
            rule.reason(),
            rule.incidentId(),
            rule.active(),
            Instant.now().toString()
        );
        repository.upsertWafBan(record);
        broadcastSync("WAF_UPSERT:" + rule.id());
        recordAudit(actor, "WAF_BAN_PERSIST", rule.ipOrCidr(), "Persisted WAF ban " + rule.id());
        return record;
    }

    public synchronized Map<String, Object> rollbackPolicy(String ruleId, String actor, String reasonText) {
        String cleanActor = actor != null && !actor.isBlank() ? actor : "security-admin";
        String cleanReason = reasonText != null && !reasonText.isBlank() ? reasonText : "Canary rollback triggered";

        int updatedPolicies = repository.updateRuntimePolicyStatus(ruleId, "ROLLED_BACK");
        int deactivatedBans = repository.deactivateWafBan(ruleId);
        boolean removedWorkflow = workflowStateService.removeRuleById(ruleId);
        boolean revokedWaf = dynamicWafService.removeBan(ruleId);

        if (updatedPolicies > 0 || deactivatedBans > 0 || removedWorkflow || revokedWaf) {
            rollbackCount.incrementAndGet();
        }

        broadcastSync("ROLLBACK:" + ruleId);
        recordAudit(cleanActor, "POLICY_ROLLBACK", ruleId, cleanReason);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", ruleId);
        result.put("status", "ROLLED_BACK");
        result.put("removedFromWorkflow", removedWorkflow);
        result.put("revokedFromWaf", revokedWaf);
        result.put("persistedPolicyUpdated", updatedPolicies > 0);
        result.put("reason", cleanReason);
        result.put("rolledBackAt", Instant.now().toString());
        return result;
    }

    public Map<String, Object> getStatus() {
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("enforcementMode", enforcementMode);
        status.put("shadowAuditOnly", isShadowMode());
        status.put("updatedBy", updatedBy);
        status.put("reason", reason);
        status.put("updatedAtIso", updatedAtIso);
        status.put("rollbackCount", rollbackCount.get());
        status.put("activeWafBanCount", dynamicWafService.getActiveBans().size());
        status.put("activeWorkflowRuleCount", workflowStateService.getRules().size());
        status.put("persistedPolicies", repository.findAllRuntimePolicies());
        status.put("persistedWafBans", repository.findAllWafBans());
        return status;
    }

    private void broadcastSync(String message) {
        if (redisTemplate != null) {
            try {
                redisTemplate.convertAndSend(REDIS_SYNC_CHANNEL, message);
            } catch (Exception ex) {
                log.debug("Redis pub/sub sync skipped (Redis unavailable): {}", ex.getMessage());
            }
        }
    }

    private void recordAudit(String actor, String action, String target, String summary) {
        if (auditLedgerService != null) {
            try {
                auditLedgerService.appendEntry(actor, action, target, summary);
            } catch (Exception ex) {
                log.debug("Audit ledger append skipped: {}", ex.getMessage());
            }
        }
    }
}
