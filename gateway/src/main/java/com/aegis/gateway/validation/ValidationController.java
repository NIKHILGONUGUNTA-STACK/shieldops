package com.aegis.gateway.validation;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * REST endpoints for inline schema validation, mass-assignment, and SSRF guardrails.
 */
@RestController
@RequestMapping("/api/v1/security/validation")
public class ValidationController {

    private final InlineSchemaValidationService validationService;
    private final SsrfGuardService ssrfGuardService;

    public ValidationController(
            InlineSchemaValidationService validationService,
            SsrfGuardService ssrfGuardService) {
        this.validationService = validationService;
        this.ssrfGuardService = ssrfGuardService;
    }

    @GetMapping("/summary")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<Map<String, Object>> summary() {
        return ResponseEntity.ok(validationService.getSummary());
    }

    @PostMapping("/test-url")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<ValidationDecision> testUrl(@RequestBody Map<String, String> payload) {
        String url = payload != null ? payload.getOrDefault("url", "") : "";
        return ResponseEntity.ok(ssrfGuardService.validateUrl(url));
    }

    @PostMapping("/test-payload")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<ValidationDecision> testPayload(@RequestBody Map<String, Object> payload) {
        String path = payload != null && payload.get("path") != null ? payload.get("path").toString() : "/api/v1/customers";
        String body = payload != null && payload.get("body") != null ? payload.get("body").toString() : "{}";
        return ResponseEntity.ok(validationService.validateJsonPayload(path, body));
    }
}
