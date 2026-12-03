package com.aegis.gateway.ratelimit;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/security/ratelimit")
public class RateLimitController {

    private final AtomicRateLimitService rateLimitService;

    public RateLimitController(AtomicRateLimitService rateLimitService) {
        this.rateLimitService = rateLimitService;
    }

    @GetMapping("/metrics")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<Map<String, Object>> metrics() {
        return ResponseEntity.ok(rateLimitService.getMetrics());
    }

    @PostMapping("/policies")
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<RateLimitPolicy> upsertPolicy(@RequestBody RateLimitPolicy policy) {
        return ResponseEntity.ok(rateLimitService.upsertPolicy(policy));
    }

    @PostMapping("/probe")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<RateLimitDecision> probe(@RequestBody Map<String, String> payload) {
        String ip = payload != null ? payload.getOrDefault("clientIp", "198.51.100.10") : "198.51.100.10";
        String subject = payload != null ? payload.get("subject") : null;
        String tenantId = payload != null ? payload.get("tenantId") : null;
        String path = payload != null ? payload.getOrDefault("path", "/api/v1/customers") : "/api/v1/customers";
        return ResponseEntity.ok(rateLimitService.evaluate(ip, subject, tenantId, path));
    }
}
