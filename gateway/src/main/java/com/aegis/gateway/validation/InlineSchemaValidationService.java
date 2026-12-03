package com.aegis.gateway.validation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Validates mutating JSON payloads against mass-assignment hazards (OWASP API3:2023),
 * payload size bounds, and embedded SSRF URL fields (OWASP API7:2023).
 */
@Service
public class InlineSchemaValidationService {

    private static final Set<String> RESTRICTED_MASS_ASSIGNMENT_FIELDS = Set.of(
        "role", "roles", "isadmin", "admin", "tenanttier", "approved",
        "kycverified", "creditlimit", "accountbalance", "internalsecret", "superuser"
    );

    private static final Set<String> URL_FIELD_NAMES = Set.of(
        "callbackurl", "webhookurl", "targeturl", "redirecturi", "endpointurl", "url"
    );

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final SsrfGuardService ssrfGuardService;
    private final int maxBodyBytes;

    private final AtomicLong totalPayloadsValidated = new AtomicLong(0);
    private final AtomicLong massAssignmentBlocked = new AtomicLong(0);
    private final AtomicLong payloadLimitBlocked = new AtomicLong(0);
    private final Deque<Map<String, Object>> recentViolations = new ConcurrentLinkedDeque<>();

    public InlineSchemaValidationService(
            SsrfGuardService ssrfGuardService,
            @Value("${aegis.validation.max-body-bytes:1048576}") int maxBodyBytes) {
        this.ssrfGuardService = ssrfGuardService;
        this.maxBodyBytes = maxBodyBytes;
    }

    public ValidationDecision validateJsonPayload(String requestPath, String jsonBody) {
        totalPayloadsValidated.incrementAndGet();
        if (jsonBody == null || jsonBody.isBlank()) {
            return ValidationDecision.allow();
        }

        if (jsonBody.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > maxBodyBytes) {
            payloadLimitBlocked.incrementAndGet();
            recordViolation("ERR_PAYLOAD_TOO_LARGE", requestPath, List.of(), List.of());
            return ValidationDecision.block(
                "ERR_PAYLOAD_TOO_LARGE",
                "Request payload exceeds maximum allowed size (" + maxBodyBytes + " bytes).",
                List.of(),
                List.of()
            );
        }

        boolean isAdminSecurityRoute = requestPath != null
                && (requestPath.startsWith("/api/v1/security/") || requestPath.startsWith("/api/v1/admin/"));
        JsonNode root;
        try {
            root = objectMapper.readTree(jsonBody);
        } catch (Exception e) {
            return ValidationDecision.block("ERR_INVALID_JSON", "Malformed JSON request payload.", List.of(), List.of());
        }

        List<String> blockedFields = new ArrayList<>();
        List<String> blockedUrls = new ArrayList<>();
        inspectNode(root, 0, isAdminSecurityRoute, blockedFields, blockedUrls);

        if (!blockedFields.isEmpty()) {
            massAssignmentBlocked.incrementAndGet();
            recordViolation("ERR_MASS_ASSIGNMENT_BLOCKED", requestPath, blockedFields, List.of());
            return ValidationDecision.block(
                "ERR_MASS_ASSIGNMENT_BLOCKED",
                "Restricted properties are not assignable on this endpoint: " + String.join(", ", blockedFields),
                blockedFields,
                List.of()
            );
        }

        if (!blockedUrls.isEmpty()) {
            recordViolation("ERR_SSRF_BLOCKED", requestPath, List.of(), blockedUrls);
            return ValidationDecision.block(
                "ERR_SSRF_BLOCKED",
                "Embedded URL targets a restricted internal or metadata network.",
                List.of(),
                blockedUrls
            );
        }

        return ValidationDecision.allow();
    }

    private void inspectNode(
            JsonNode node,
            int depth,
            boolean isAdminSecurityRoute,
            List<String> blockedFields,
            List<String> blockedUrls) {
        if (node == null || depth > 8) {
            return;
        }
        if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                String key = entry.getKey();
                String lowerKey = key.toLowerCase(Locale.ROOT);
                JsonNode val = entry.getValue();

                if (!isAdminSecurityRoute && RESTRICTED_MASS_ASSIGNMENT_FIELDS.contains(lowerKey)) {
                    blockedFields.add(key);
                }

                if (URL_FIELD_NAMES.contains(lowerKey) && val != null && val.isTextual()) {
                    ValidationDecision ssrfDecision = ssrfGuardService.validateUrl(val.asText());
                    if (!ssrfDecision.allowed()) {
                        blockedUrls.add(val.asText());
                    }
                }

                inspectNode(val, depth + 1, isAdminSecurityRoute, blockedFields, blockedUrls);
            }
        } else if (node.isArray()) {
            for (JsonNode item : node) {
                inspectNode(item, depth + 1, isAdminSecurityRoute, blockedFields, blockedUrls);
            }
        }
    }

    private void recordViolation(String code, String path, List<String> fields, List<String> urls) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("code", code);
        item.put("path", path != null ? path : "");
        item.put("blockedFields", List.copyOf(fields));
        item.put("blockedUrls", List.copyOf(urls));
        item.put("timestamp", java.time.Instant.now().toString());
        recentViolations.addFirst(item);
        while (recentViolations.size() > 50) {
            recentViolations.pollLast();
        }
    }

    public Map<String, Object> getSummary() {
        Map<String, Object> out = new LinkedHashMap<>(ssrfGuardService.getSummary());
        out.put("totalPayloadsValidated", totalPayloadsValidated.get());
        out.put("massAssignmentBlocked", massAssignmentBlocked.get());
        out.put("payloadLimitBlocked", payloadLimitBlocked.get());
        out.put("recentViolations", List.copyOf(recentViolations));
        return out;
    }
}
