package com.aegis.transaction;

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

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Verifies gateway-signed X-Aegis-Internal-Signature HMAC attestation headers
 * on downstream service boundaries when enforce-internal-trust is enabled.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class InternalTrustVerificationFilter extends OncePerRequestFilter {

    private final boolean enforceInternalTrust;
    private final String internalSecret;
    private final long maxDriftSeconds;

    public InternalTrustVerificationFilter(
            @Value("${aegis.security.enforce-internal-trust:false}") boolean enforceInternalTrust,
            @Value("${aegis.security.internal-secret:${AEGIS_INTERNAL_SECRET:}}") String internalSecret,
            @Value("${aegis.security.max-drift-seconds:60}") long maxDriftSeconds) {
        this.enforceInternalTrust = enforceInternalTrust;
        this.internalSecret = internalSecret;
        this.maxDriftSeconds = maxDriftSeconds;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path != null && path.startsWith("/actuator");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (!enforceInternalTrust) {
            filterChain.doFilter(request, response);
            return;
        }

        if (!verifyRequest(request)) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"title\":\"Forbidden\",\"status\":403,\"code\":\"ERR_INTERNAL_TRUST_REQUIRED\",\"detail\":\"Missing or invalid gateway trust attestation.\"}");
            return;
        }

        filterChain.doFilter(request, response);
    }

    public boolean verifyRequest(HttpServletRequest request) {
        String headerValue = request.getHeader("X-Aegis-Internal-Signature");
        if (headerValue == null || headerValue.isBlank() || internalSecret == null || internalSecret.isBlank()) {
            return false;
        }

        String timestamp = null;
        String signature = null;
        for (String part : headerValue.split(";")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("t=")) {
                timestamp = trimmed.substring(2);
            } else if (trimmed.startsWith("sig=")) {
                signature = trimmed.substring(4);
            }
        }
        if (timestamp == null || signature == null) {
            return false;
        }

        try {
            long ts = Long.parseLong(timestamp);
            if (Math.abs(Instant.now().getEpochSecond() - ts) > maxDriftSeconds) {
                return false;
            }
            String payload = timestamp + ":"
                + safeTrim(request.getHeader("X-Correlation-Id")) + ":"
                + safeTrim(request.getHeader("X-Aegis-User-Id")) + ":"
                + safeTrim(request.getHeader("X-Aegis-Customer-Id")) + ":"
                + safeTrim(request.getHeader("X-Aegis-Roles")) + ":"
                + (request.getMethod() != null ? request.getMethod().trim().toUpperCase() : "") + ":"
                + canonicalizePath(request.getRequestURI());

            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(internalSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String expected = HexFormat.of().formatHex(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
            return MessageDigest.isEqual(
                signature.getBytes(StandardCharsets.UTF_8),
                expected.getBytes(StandardCharsets.UTF_8)
            );
        } catch (Exception e) {
            return false;
        }
    }

    private static String safeTrim(String val) {
        return val != null ? val.trim() : "";
    }

    private static String canonicalizePath(String path) {
        if (path == null) {
            return "/";
        }
        String p = path.trim();
        if (p.startsWith("/api/v1/")) {
            p = p.substring(7);
        }
        if (!p.startsWith("/")) {
            p = "/" + p;
        }
        if (p.length() > 1 && p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p;
    }
}
