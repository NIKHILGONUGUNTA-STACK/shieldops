package com.aegis.gateway.audit;

import java.util.regex.Pattern;

/**
 * Sanitizes logs, error messages, and audit payloads to prevent accidental leakage
 * of Bearer tokens, JWTs, credentials, PANs, SSNs, or internal stack traces.
 */
public final class LogSanitizer {

    private static final Pattern BEARER_PATTERN = Pattern.compile("(?i)Bearer\\s+[A-Za-z0-9._-]+");
    private static final Pattern JWT_PATTERN = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}");
    private static final Pattern SECRET_KV_PATTERN = Pattern.compile("(?i)(password|secret|token|api[_-]?key|authorization)\\s*[:=]\\s*[^\\s,;]+");
    private static final Pattern SSN_PATTERN = Pattern.compile("\\b\\d{3}-\\d{2}-\\d{4}\\b");
    private static final Pattern PAN_GROUPED_PATTERN = Pattern.compile("\\b\\d{4}[- ]\\d{4}[- ]\\d{4}[- ]\\d{4}\\b");
    private static final Pattern PAN_RAW_PATTERN = Pattern.compile("\\b\\d{13,16}\\b");
    private static final Pattern STACK_FRAME_PATTERN = Pattern.compile("(?s)(?:Caused by:|\\bat\\s+[a-zA-Z0-9_$.]+\\([^)]*\\)).*$");

    private LogSanitizer() {
    }

    public static String sanitize(String input) {
        if (input == null) {
            return "";
        }
        String clean = input;
        clean = BEARER_PATTERN.matcher(clean).replaceAll("Bearer [REDACTED]");
        clean = JWT_PATTERN.matcher(clean).replaceAll("[REDACTED_JWT]");
        clean = SECRET_KV_PATTERN.matcher(clean).replaceAll("$1=[REDACTED]");
        clean = SSN_PATTERN.matcher(clean).replaceAll("***-**-****");
        clean = PAN_GROUPED_PATTERN.matcher(clean).replaceAll("[REDACTED_PAN]");
        clean = PAN_RAW_PATTERN.matcher(clean).replaceAll("[REDACTED_PAN]");
        clean = STACK_FRAME_PATTERN.matcher(clean).replaceAll("[REDACTED_TRACE]");
        return clean.trim();
    }
}
