package com.aegis.gateway.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Application-layer Zero-Trust mTLS & SPIFFE identity attestation filter.
 * Validates Envoy X-Forwarded-Client-Cert (XFCC) URI SANs and X-Spiffe-Id headers
 * when strict mesh mode is enabled.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 22)
public class ZeroTrustMeshFilter extends OncePerRequestFilter {

    private static final Pattern XFCC_URI_PATTERN = Pattern.compile("URI=([^;,\\s]+)");

    private final boolean strictMtls;
    private final String trustDomain;
    private final String allowedSpiffePrefix;
    private final ObjectMapper objectMapper = new ObjectMapper();

    private final AtomicLong totalChecked = new AtomicLong(0);
    private final AtomicLong verifiedCount = new AtomicLong(0);
    private final AtomicLong rejectedCount = new AtomicLong(0);
    private final Map<String, Map<String, Object>> verifiedPeers = new ConcurrentHashMap<>();
    private final Deque<Map<String, Object>> recentRejections = new ConcurrentLinkedDeque<>();

    public ZeroTrustMeshFilter(
            @Value("${aegis.mesh.strict-mtls:false}") boolean strictMtls,
            @Value("${aegis.mesh.trust-domain:cluster.local}") String trustDomain,
            @Value("${aegis.mesh.allowed-spiffe-prefix:spiffe://cluster.local/ns/aegis/sa/}") String allowedSpiffePrefix) {
        this.strictMtls = strictMtls;
        this.trustDomain = trustDomain;
        this.allowedSpiffePrefix = allowedSpiffePrefix;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        if (path != null && (path.startsWith("/actuator") || path.startsWith("/api/v1/security/mesh"))) {
            filterChain.doFilter(request, response);
            return;
        }

        String xfcc = request.getHeader("X-Forwarded-Client-Cert");
        String explicitSpiffe = request.getHeader("X-Spiffe-Id");
        String candidateHeader = (xfcc != null && !xfcc.isBlank()) ? xfcc : explicitSpiffe;

        MeshAttestationResult result = verifySpiffeHeader(candidateHeader);

        if (strictMtls && !result.allowed()) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("title", "Zero-Trust mTLS Attestation Failed");
            body.put("status", 403);
            body.put("code", result.code());
            body.put("detail", result.reason());
            body.put("spiffeId", result.spiffeId());
            response.getWriter().write(objectMapper.writeValueAsString(body));
            return;
        }

        filterChain.doFilter(request, response);
    }

    public MeshAttestationResult verifySpiffeHeader(String headerValue) {
        totalChecked.incrementAndGet();
        if (headerValue == null || headerValue.isBlank()) {
            if (strictMtls) {
                rejectedCount.incrementAndGet();
                recordRejection("ERR_MTLS_SPIFFE_REQUIRED", "none", "Missing XFCC or SPIFFE client certificate identity.");
            }
            return new MeshAttestationResult(false, null, "ERR_MTLS_SPIFFE_REQUIRED", "Missing X-Forwarded-Client-Cert or X-Spiffe-Id header.");
        }

        String spiffeId = extractSpiffeUri(headerValue);
        if (spiffeId == null || !spiffeId.startsWith(allowedSpiffePrefix)) {
            rejectedCount.incrementAndGet();
            recordRejection("ERR_MTLS_SPIFFE_UNTRUSTED", spiffeId != null ? spiffeId : headerValue,
                "SPIFFE ID does not match trusted prefix: " + allowedSpiffePrefix);
            return new MeshAttestationResult(false, spiffeId, "ERR_MTLS_SPIFFE_UNTRUSTED",
                "Untrusted SPIFFE identity. Expected prefix: " + allowedSpiffePrefix);
        }

        verifiedCount.incrementAndGet();
        verifiedPeers.compute(spiffeId, (id, existing) -> {
            long calls = existing != null ? ((Number) existing.get("verifiedCalls")).longValue() + 1L : 1L;
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("spiffeId", id);
            entry.put("trustDomain", trustDomain);
            entry.put("verifiedCalls", calls);
            entry.put("lastSeenAt", Instant.now().toString());
            return entry;
        });

        return new MeshAttestationResult(true, spiffeId, "VERIFIED", "Valid SPIFFE workload certificate attested.");
    }

    public Map<String, Object> getMeshStatus() {
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("strictMtlsEnabled", strictMtls);
        status.put("trustDomain", trustDomain);
        status.put("allowedSpiffePrefix", allowedSpiffePrefix);
        status.put("totalChecked", totalChecked.get());
        status.put("verifiedCount", verifiedCount.get());
        status.put("rejectedCount", rejectedCount.get());
        status.put("verifiedPeers", new ArrayList<>(verifiedPeers.values()));
        status.put("recentRejections", new ArrayList<>(recentRejections));
        status.put("checkedAt", Instant.now().toString());
        return status;
    }

    private String extractSpiffeUri(String headerValue) {
        String trimmed = headerValue.trim();
        if (trimmed.startsWith("spiffe://")) {
            return trimmed;
        }
        Matcher m = XFCC_URI_PATTERN.matcher(trimmed);
        if (m.find()) {
            String raw = m.group(1).replace("\"", "");
            return raw.startsWith("spiffe://") ? raw : null;
        }
        return null;
    }

    private void recordRejection(String code, String spiffeId, String reason) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("code", code);
        event.put("spiffeId", spiffeId);
        event.put("reason", reason);
        event.put("timestamp", Instant.now().toString());
        recentRejections.addFirst(event);
        while (recentRejections.size() > 50) {
            recentRejections.removeLast();
        }
    }

    public record MeshAttestationResult(boolean allowed, String spiffeId, String code, String reason) {}
}
