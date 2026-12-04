package com.aegis.gateway.audit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@ActiveProfiles("test")
class AuditLedgerAndRotationTest {

    @Autowired
    private AuditLedgerService auditLedgerService;

    @Autowired
    private AuditLedgerRepository auditLedgerRepository;

    @Autowired
    private KeyRotationService keyRotationService;

    @Autowired
    private AuditLedgerController auditLedgerController;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void cleanLedger() {
        auditLedgerRepository.deleteAll();
    }

    @Test
    void auditLedgerVerifiesIntactChainAndDetectsOutOfBandTamper() {
        AuditLedgerEntry e1 = auditLedgerService.appendEntry("admin@aegis", "WAF_IP_BAN", "203.0.113.10", "Blocked scanner IP");
        AuditLedgerEntry e2 = auditLedgerService.appendEntry("admin@aegis", "TOKEN_REVOKE", "sub-42", "Revoked compromised session");
        AuditLedgerEntry e3 = auditLedgerService.appendEntry("soar-engine", "POLICY_PROMOTE", "rule-9", "Promoted candidate policy");

        assertEquals(1L, e1.seqIndex());
        assertEquals(AuditLedgerService.GENESIS_HASH, e1.prevHash());
        assertEquals(e1.entryHash(), e2.prevHash());
        assertEquals(e2.entryHash(), e3.prevHash());

        AuditLedgerService.ChainVerificationResult intact = auditLedgerService.verifyChainIntegrity();
        assertEquals("INTACT", intact.status());
        assertEquals(3L, intact.verifiedCount());
        assertNull(intact.tamperedSeqIndex());

        // Simulate out-of-band SQL row tampering on seq_index = 2
        jdbcTemplate.update("UPDATE immutable_audit_ledger SET payload_summary = 'silently altered' WHERE seq_index = 2");

        AuditLedgerService.ChainVerificationResult tampered = auditLedgerService.verifyChainIntegrity();
        assertEquals("TAMPER_DETECTED", tampered.status());
        assertEquals(2L, tampered.tamperedSeqIndex());
        assertEquals(1L, tampered.verifiedCount());
    }

    @Test
    void logSanitizerRedactsSecretsTokensPiiAndTraces() {
        String raw = "Auth failed for Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig12345 " +
            "with secret=superSecret99 PAN 4111-2222-3333-4444 SSN 123-45-6789 " +
            "Caused by: java.sql.SQLException: bad query";

        String sanitized = LogSanitizer.sanitize(raw);
        assertFalse(sanitized.contains("superSecret99"));
        assertFalse(sanitized.contains("4111-2222-3333-4444"));
        assertFalse(sanitized.contains("123-45-6789"));
        assertFalse(sanitized.contains("SQLException"));
        assertTrue(sanitized.contains("Bearer [REDACTED]"));
        assertTrue(sanitized.contains("[REDACTED_PAN]"));
        assertTrue(sanitized.contains("***-**-****"));
        assertTrue(sanitized.contains("[REDACTED_TRACE]"));
    }

    @Test
    void keyRotationSupportsDualKeyGraceWindow() {
        KeyRotationService rotation = new KeyRotationService("initial-secret-key-at-least-32-chars");
        String payload = "corr-1|user-1|POST|/api/v1/transfers";
        String oldSig = rotation.signHmacSha256(payload);
        assertTrue(rotation.verifyHmacSha256(payload, oldSig));

        rotation.rotateKey("rotated-secret-key-at-least-32-chars!");
        String newSig = rotation.signHmacSha256(payload);
        assertNotEquals(oldSig, newSig);

        // Both old (grace) and new (active) signatures verify during rotation window
        assertTrue(rotation.verifyHmacSha256(payload, oldSig));
        assertTrue(rotation.verifyHmacSha256(payload, newSig));

        rotation.clearGraceKey();
        assertFalse(rotation.verifyHmacSha256(payload, oldSig));
        assertTrue(rotation.verifyHmacSha256(payload, newSig));
    }

    @Test
    @WithMockUser(roles = "SECURITY_ADMIN")
    void controllerExposesLedgerVerifyAndRotationEndpoints() throws Exception {
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(auditLedgerController).build();

        mockMvc.perform(post("/api/v1/security/audit/record")
                        .contentType("application/json")
                        .content("{\"actor\":\"secops\",\"action\":\"KILL_SWITCH\",\"target\":\"soar\",\"payloadSummary\":\"Enabled safe mode\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.seqIndex").value(1));

        mockMvc.perform(post("/api/v1/security/audit/verify"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("INTACT"))
                .andExpect(jsonPath("$.verifiedCount").value(1));

        mockMvc.perform(get("/api/v1/security/audit/ledger"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verification.status").value("INTACT"))
                .andExpect(jsonPath("$.entries").isArray());
    }
}
