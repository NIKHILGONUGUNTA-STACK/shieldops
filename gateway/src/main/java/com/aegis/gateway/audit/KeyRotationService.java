package com.aegis.gateway.audit;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Dual-key HMAC rotation service supporting zero-downtime key rollover
 * with an active signing key and a previous grace verification key.
 */
@Service
public class KeyRotationService {

    private static final String HMAC_ALG = "HmacSHA256";

    private volatile String activeKey;
    private volatile String previousGraceKey;
    private final AtomicInteger keyVersion = new AtomicInteger(1);
    private volatile String lastRotatedAt = Instant.now().toString();

    public KeyRotationService(
            @Value("${aegis.security.internal-secret:aegis-internal-trust-secret-key-32chars!}") String initialSecret) {
        this.activeKey = initialSecret;
        this.previousGraceKey = null;
    }

    public String signHmacSha256(String payload) {
        return computeHmacHex(activeKey, payload != null ? payload : "");
    }

    public String getActiveKey() {
        return activeKey;
    }

    public boolean verifyHmacSha256(String payload, String signatureHex) {
        if (signatureHex == null || signatureHex.isBlank()) {
            return false;
        }
        String safePayload = payload != null ? payload : "";
        byte[] provided = signatureHex.trim().getBytes(StandardCharsets.UTF_8);

        byte[] expectedActive = computeHmacHex(activeKey, safePayload).getBytes(StandardCharsets.UTF_8);
        if (MessageDigest.isEqual(expectedActive, provided)) {
            return true;
        }

        String grace = previousGraceKey;
        if (grace != null && !grace.isBlank()) {
            byte[] expectedGrace = computeHmacHex(grace, safePayload).getBytes(StandardCharsets.UTF_8);
            return MessageDigest.isEqual(expectedGrace, provided);
        }
        return false;
    }

    public synchronized Map<String, Object> rotateKey(String newSecret) {
        if (newSecret == null || newSecret.trim().length() < 16) {
            throw new IllegalArgumentException("New signing key must be at least 16 characters.");
        }
        this.previousGraceKey = this.activeKey;
        this.activeKey = newSecret.trim();
        this.keyVersion.incrementAndGet();
        this.lastRotatedAt = Instant.now().toString();
        return getStatus();
    }

    public synchronized Map<String, Object> clearGraceKey() {
        this.previousGraceKey = null;
        return getStatus();
    }

    public Map<String, Object> getStatus() {
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("keyVersion", keyVersion.get());
        status.put("graceWindowActive", previousGraceKey != null && !previousGraceKey.isBlank());
        status.put("lastRotatedAt", lastRotatedAt);
        return status;
    }

    private String computeHmacHex(String secret, String payload) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALG));
            byte[] bytes = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(bytes);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute HMAC-SHA256", e);
        }
    }
}
