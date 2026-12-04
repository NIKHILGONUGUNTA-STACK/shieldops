package com.aegis.gateway.policycontrol;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/security/policy-control")
public class PolicyControlController {

    private final PolicyKillSwitchService policyKillSwitchService;

    public PolicyControlController(PolicyKillSwitchService policyKillSwitchService) {
        this.policyKillSwitchService = policyKillSwitchService;
    }

    @GetMapping("/status")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<Map<String, Object>> status() {
        return ResponseEntity.ok(policyKillSwitchService.getStatus());
    }

    @PostMapping("/kill-switch")
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<Map<String, Object>> toggleKillSwitch(
            @RequestBody Map<String, Object> payload,
            Authentication authentication) {
        boolean shadow = payload != null && Boolean.TRUE.equals(payload.get("shadowAuditOnly"));
        String reason = payload != null && payload.get("reason") != null ? payload.get("reason").toString() : null;
        String actor = authentication != null ? authentication.getName() : "security-admin";
        return ResponseEntity.ok(policyKillSwitchService.toggleKillSwitch(shadow, actor, reason));
    }

    @PostMapping("/rollback/{ruleId}")
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<Map<String, Object>> rollbackRule(
            @PathVariable String ruleId,
            @RequestBody(required = false) Map<String, String> payload,
            Authentication authentication) {
        String reason = payload != null ? payload.get("reason") : null;
        String actor = authentication != null ? authentication.getName() : "security-admin";
        return ResponseEntity.ok(policyKillSwitchService.rollbackPolicy(ruleId, actor, reason));
    }

    @PostMapping("/policies")
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<PersistentPolicyRepository.RuntimePolicyRecord> persistPolicy(
            @RequestBody Map<String, String> payload,
            Authentication authentication) {
        String policyId = payload.getOrDefault("policyId", "POL-" + System.currentTimeMillis());
        String policyType = payload.getOrDefault("policyType", "WORKFLOW_RULE");
        String targetPattern = payload.getOrDefault("targetPattern", "/api/v1/*");
        String payloadJson = payload.getOrDefault("payloadJson", "{}");
        String actor = authentication != null ? authentication.getName() : "security-admin";
        return ResponseEntity.ok(
            policyKillSwitchService.persistRuntimePolicy(policyId, policyType, targetPattern, payloadJson, actor)
        );
    }
}
