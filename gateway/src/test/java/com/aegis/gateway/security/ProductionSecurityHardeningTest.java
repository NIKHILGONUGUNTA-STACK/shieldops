package com.aegis.gateway.security;

import com.aegis.gateway.audit.KeyRotationService;
import com.aegis.gateway.policycontrol.PolicyKillSwitchService;
import com.aegis.gateway.policycontrol.PolicySyncSubscriber;
import com.aegis.gateway.soar.*;
import com.aegis.gateway.workflow.WorkflowRule;
import com.aegis.gateway.workflow.WorkflowStateService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.DefaultMessage;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ProductionSecurityHardeningTest {

    @Test
    void soarWebhookCallbackRequiresValidHmacSignature() throws Exception {
        SoarTicketingService ticketingService = mock(SoarTicketingService.class);
        SoarTicket ticket = mock(SoarTicket.class);
        when(ticketingService.handleCallback("EXT-101", "RESOLVED", "Mitigated")).thenReturn(Optional.of(ticket));

        SoarController controller = new SoarController(
            new DynamicWafService(null),
            mock(TokenRevocationService.class),
            ticketingService,
            mock(AdaptiveChallengeService.class)
        );
        String secret = "prod-webhook-secret-minimum-32-chars!";
        controller.setSoarWebhookSecret(secret);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller).build();

        String body = "{\"externalTicketId\":\"EXT-101\",\"status\":\"RESOLVED\",\"comment\":\"Mitigated\"}";

        // 1. Missing signature -> 401
        mockMvc.perform(post("/api/v1/security/soar/tickets/callback")
                        .contentType("application/json")
                        .content(body))
                .andExpect(status().isUnauthorized());

        // 2. Invalid signature -> 401
        mockMvc.perform(post("/api/v1/security/soar/tickets/callback")
                        .header("X-Webhook-Signature", "deadbeef")
                        .contentType("application/json")
                        .content(body))
                .andExpect(status().isUnauthorized());

        // 3. Valid HMAC-SHA256 signature -> 200
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String validSig = HexFormat.of().formatHex(mac.doFinal("EXT-101|RESOLVED|Mitigated".getBytes(StandardCharsets.UTF_8)));

        mockMvc.perform(post("/api/v1/security/soar/tickets/callback")
                        .header("X-Webhook-Signature", validSig)
                        .contentType("application/json")
                        .content(body))
                .andExpect(status().isOk());
    }

    @Test
    void tokenRevocationFilterHonorsKillSwitchShadowModeForWafBans() throws Exception {
        DynamicWafService wafService = new DynamicWafService(null);
        wafService.addBan("198.51.100.55", "Brute force", "INC-1", Duration.ofHours(1), "TEST");

        PolicyKillSwitchService killSwitch = mock(PolicyKillSwitchService.class);
        TokenRevocationFilter filter = new TokenRevocationFilter(
            mock(TokenRevocationService.class), wafService, new ObjectMapper()
        );
        filter.setPolicyKillSwitchService(killSwitch);

        // Enforcing -> 403
        when(killSwitch.isShadowMode()).thenReturn(false);
        MockHttpServletRequest req1 = new MockHttpServletRequest("GET", "/api/v1/customers");
        req1.setRemoteAddr("198.51.100.55");
        MockHttpServletResponse res1 = new MockHttpServletResponse();
        filter.doFilter(req1, res1, (r, s) -> fail("Banned IP must be blocked in ENFORCING mode"));
        assertEquals(403, res1.getStatus());

        // Shadow mode -> 200 with X-Aegis-KillSwitch header
        when(killSwitch.isShadowMode()).thenReturn(true);
        MockHttpServletRequest req2 = new MockHttpServletRequest("GET", "/api/v1/customers");
        req2.setRemoteAddr("198.51.100.55");
        MockHttpServletResponse res2 = new MockHttpServletResponse();
        filter.doFilter(req2, res2, (r, s) -> ((MockHttpServletResponse) s).setStatus(200));
        assertEquals(200, res2.getStatus());
        assertEquals(PolicyKillSwitchService.MODE_SHADOW, res2.getHeader("X-Aegis-KillSwitch"));
    }

    @Test
    void internalTrustAttestationUsesKeyRotationActiveKey() throws Exception {
        KeyRotationService rotation = new KeyRotationService("old-secret-key-minimum-32-chars!!");
        rotation.rotateKey("new-rotated-secret-key-32-chars!!");

        InternalTrustAttestationFilter filter = new InternalTrustAttestationFilter("fallback-unused");
        filter.setKeyRotationService(rotation);

        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/accounts/acc-1");
        req.addHeader(TrustTokenUtils.CORRELATION_ID_HEADER, "corr-99");
        MockHttpServletResponse res = new MockHttpServletResponse();

        filter.doFilter(req, res, (wrappedReq, r) -> {
            jakarta.servlet.http.HttpServletRequest httpReq = (jakarta.servlet.http.HttpServletRequest) wrappedReq;
            String sigHeader = httpReq.getHeader(TrustTokenUtils.SIGNATURE_HEADER);
            assertTrue(TrustTokenUtils.verifyAttestationHeader(
                sigHeader, "corr-99", "anonymous", "", "", "GET", "/api/v1/accounts/acc-1",
                rotation.getActiveKey(), 60
            ));
        });
    }

    @Test
    void policySyncSubscriberProcessesRollbackAndHydratesStore() {
        PolicyKillSwitchService killSwitch = mock(PolicyKillSwitchService.class);
        WorkflowStateService wfService = new WorkflowStateService(null);
        wfService.addRule(new WorkflowRule("RULE-SYNC-1", "POST", "^/api/v1/test$", List.of("GET /api/v1/accounts"), "sync test"));
        DynamicWafService wafService = new DynamicWafService(null);

        PolicySyncSubscriber subscriber = new PolicySyncSubscriber(killSwitch, wfService, wafService);
        subscriber.onMessage(
            new DefaultMessage("aegis:policy:sync".getBytes(StandardCharsets.UTF_8), "ROLLBACK:RULE-SYNC-1".getBytes(StandardCharsets.UTF_8)),
            null
        );

        assertFalse(wfService.getRules().stream().anyMatch(r -> "RULE-SYNC-1".equals(r.getId())));
        verify(killSwitch, times(1)).hydrateFromPersistentStore();
    }
}
