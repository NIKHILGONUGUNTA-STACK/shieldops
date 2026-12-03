package com.aegis.gateway.validation;

import java.time.Instant;
import java.util.List;

/**
 * Outcome of inline request schema, mass-assignment, and SSRF validation.
 */
public record ValidationDecision(
    boolean allowed,
    String violationCode,
    String reason,
    List<String> blockedFields,
    List<String> blockedUrls,
    Instant evaluatedAt
) {
    public static ValidationDecision allow() {
        return new ValidationDecision(true, "NONE", "Request passed inline schema and SSRF checks.", List.of(), List.of(), Instant.now());
    }

    public static ValidationDecision block(String code, String reason, List<String> fields, List<String> urls) {
        return new ValidationDecision(false, code, reason, List.copyOf(fields), List.copyOf(urls), Instant.now());
    }
}
