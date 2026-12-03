package com.aegis.gateway.ratelimit;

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
import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Edge L7 rate-limiting filter enforcing atomic per-IP/subject/tenant quotas
 * before downstream routing.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class EdgeRateLimitFilter extends OncePerRequestFilter {

    private final AtomicRateLimitService rateLimitService;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final boolean enabled;

    public EdgeRateLimitFilter(
            AtomicRateLimitService rateLimitService,
            @Value("${aegis.ratelimit.inline-enabled:true}") boolean enabled) {
        this.rateLimitService = rateLimitService;
        this.enabled = enabled;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (!enabled || "OPTIONS".equalsIgnoreCase(request.getMethod())) {
            filterChain.doFilter(request, response);
            return;
        }

        String path = request.getRequestURI();
        if (path == null
                || path.startsWith("/actuator")
                || path.startsWith("/api/v1/security/ratelimit")
                || path.startsWith("/ws")) {
            filterChain.doFilter(request, response);
            return;
        }

        String clientIp = extractClientIp(request);
        Principal principal = request.getUserPrincipal();
        String subject = principal != null ? principal.getName() : null;
        String tenantId = request.getHeader("X-Tenant-Id");

        RateLimitDecision decision = rateLimitService.evaluate(clientIp, subject, tenantId, path);

        response.setHeader("X-RateLimit-Limit", String.valueOf(decision.limit()));
        response.setHeader("X-RateLimit-Remaining", String.valueOf(decision.remaining()));
        response.setHeader("X-RateLimit-Reset", String.valueOf(decision.resetEpochSeconds()));
        response.setHeader("X-RateLimit-Mode", decision.mode());

        if (!decision.allowed()) {
            response.setHeader("Retry-After", String.valueOf(decision.retryAfterSeconds()));
            response.setStatus(429);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("title", "Too Many Requests");
            body.put("status", 429);
            body.put("detail", "Rate limit quota exceeded for tier " + decision.tier() + ".");
            body.put("retryAfterSeconds", decision.retryAfterSeconds());
            body.put("bucketKey", decision.bucketKey());
            response.getWriter().write(objectMapper.writeValueAsString(body));
            return;
        }

        filterChain.doFilter(request, response);
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            int commaIdx = forwarded.indexOf(',');
            return (commaIdx > 0 ? forwarded.substring(0, commaIdx) : forwarded).trim();
        }
        return request.getRemoteAddr();
    }
}
