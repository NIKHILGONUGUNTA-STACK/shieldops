package com.aegis.gateway.audit;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/security/audit")
public class AuditLedgerController {

    private final AuditLedgerService auditLedgerService;
    private final KeyRotationService keyRotationService;

    public AuditLedgerController(
            AuditLedgerService auditLedgerService,
            KeyRotationService keyRotationService) {
        this.auditLedgerService = auditLedgerService;
        this.keyRotationService = keyRotationService;
    }

    @GetMapping("/ledger")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<Map<String, Object>> ledger() {
        return ResponseEntity.ok(auditLedgerService.getLedgerSummary());
    }

    @PostMapping("/verify")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<AuditLedgerService.ChainVerificationResult> verify() {
        return ResponseEntity.ok(auditLedgerService.verifyChainIntegrity());
    }

    @PostMapping("/record")
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<AuditLedgerEntry> record(
            @RequestBody Map<String, String> payload,
            Authentication authentication) {
        String actor = authentication != null ? authentication.getName() : payload.getOrDefault("actor", "security-admin");
        String action = payload.getOrDefault("action", "MANUAL_AUDIT_ATTESTATION");
        String target = payload.getOrDefault("target", "gateway-ledger");
        String summary = payload.getOrDefault("payloadSummary", "Administrative audit checkpoint");
        return ResponseEntity.ok(auditLedgerService.appendEntry(actor, action, target, summary));
    }

    @GetMapping("/rotation-status")
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<Map<String, Object>> rotationStatus() {
        return ResponseEntity.ok(keyRotationService.getStatus());
    }

    @PostMapping("/rotate-key")
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<Map<String, Object>> rotateKey(
            @RequestBody Map<String, String> payload,
            Authentication authentication) {
        String newKey = payload != null ? payload.get("newSecret") : null;
        Map<String, Object> status = keyRotationService.rotateKey(newKey);
        String actor = authentication != null ? authentication.getName() : "security-admin";
        auditLedgerService.appendEntry(
            actor,
            "KEY_ROTATION",
            "internal-trust-hmac",
            "Rotated signing key to version " + status.get("keyVersion")
        );
        return ResponseEntity.ok(status);
    }
}
