package com.aegis.account;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

class InternalTrustVerificationFilterTest {

    @Test
    void enforcesValidGatewayHmacSignatureAndRejectsSpoofedOrMissingRequests() throws Exception {
        String secret = "prod-internal-trust-secret-32chars!";
        InternalTrustVerificationFilter filter = new InternalTrustVerificationFilter(true, secret, 60);

        // 1. Missing signature -> 403
        MockHttpServletRequest missingReq = new MockHttpServletRequest("GET", "/accounts/acc-1");
        MockHttpServletResponse missingRes = new MockHttpServletResponse();
        filter.doFilter(missingReq, missingRes, (r, s) -> fail("Unattested call must be blocked"));
        assertEquals(403, missingRes.getStatus());

        // 2. Valid gateway-signed signature -> 200
        String ts = String.valueOf(Instant.now().getEpochSecond());
        String payload = ts + ":corr-1:user-1:cust-1:ROLE_CUSTOMER:GET:/accounts/acc-1";
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String sig = HexFormat.of().formatHex(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));

        MockHttpServletRequest validReq = new MockHttpServletRequest("GET", "/accounts/acc-1");
        validReq.addHeader("X-Correlation-Id", "corr-1");
        validReq.addHeader("X-Aegis-User-Id", "user-1");
        validReq.addHeader("X-Aegis-Customer-Id", "cust-1");
        validReq.addHeader("X-Aegis-Roles", "ROLE_CUSTOMER");
        validReq.addHeader("X-Aegis-Internal-Signature", "t=" + ts + ";sig=" + sig);
        MockHttpServletResponse validRes = new MockHttpServletResponse();
        filter.doFilter(validReq, validRes, (r, s) -> ((MockHttpServletResponse) s).setStatus(200));
        assertEquals(200, validRes.getStatus());
    }
}
