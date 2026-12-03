package com.aegis.gateway.validation;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * Inline gateway filter enforcing request schema, mass-assignment, and SSRF protection
 * on mutating JSON API endpoints before downstream routing.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 25)
public class InlineSchemaValidationFilter extends OncePerRequestFilter {

    private static final Set<String> MUTATING_METHODS = Set.of("POST", "PUT", "PATCH");

    private final InlineSchemaValidationService validationService;
    private final ObjectMapper objectMapper = new ObjectMapper()
            .findAndRegisterModules()
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    private final boolean enabled;

    public InlineSchemaValidationFilter(
            InlineSchemaValidationService validationService,
            @Value("${aegis.validation.inline-enabled:true}") boolean enabled) {
        this.validationService = validationService;
        this.enabled = enabled;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (!enabled) {
            filterChain.doFilter(request, response);
            return;
        }

        String method = request.getMethod() != null ? request.getMethod().toUpperCase() : "GET";
        String path = request.getRequestURI();
        String contentType = request.getContentType();

        if (!MUTATING_METHODS.contains(method)
                || path == null
                || path.startsWith("/actuator")
                || path.startsWith("/api/v1/security/validation")
                || path.startsWith("/api/v1/admin/")
                || contentType == null
                || !contentType.toLowerCase().contains("application/json")) {
            filterChain.doFilter(request, response);
            return;
        }

        byte[] bodyBytes = request.getInputStream().readAllBytes();
        String bodyStr = new String(bodyBytes, StandardCharsets.UTF_8);

        ValidationDecision decision = validationService.validateJsonPayload(path, bodyStr);
        if (!decision.allowed()) {
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write(objectMapper.writeValueAsString(decision));
            return;
        }

        HttpServletRequest replayableRequest = new CachedBodyRequestWrapper(request, bodyBytes);
        filterChain.doFilter(replayableRequest, response);
    }

    private static class CachedBodyRequestWrapper extends HttpServletRequestWrapper {
        private final byte[] body;

        CachedBodyRequestWrapper(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream bais = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public boolean isFinished() { return bais.available() == 0; }
                @Override
                public boolean isReady() { return true; }
                @Override
                public void setReadListener(ReadListener readListener) {}
                @Override
                public int read() { return bais.read(); }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }
    }
}
