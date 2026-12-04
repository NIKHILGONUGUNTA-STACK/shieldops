package com.aegis.gateway.policycontrol;

import com.aegis.gateway.soar.DynamicWafService;
import com.aegis.gateway.soar.WafBanRule;
import com.aegis.gateway.workflow.WorkflowEnforcementFilter;
import com.aegis.gateway.workflow.WorkflowRule;
import com.aegis.gateway.workflow.WorkflowStateService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@ActiveProfiles("test")
class PolicyKillSwitchAndPersistenceTest {

    @Autowired
    private PersistentPolicyRepository repository;

    @Autowired
    private PolicyKillSwitchService policyKillSwitchService;

    @Autowired
    private PolicyControlController policyControlController;

    @Autowired
    private WorkflowStateService workflowStateService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void resetTables() {
        jdbcTemplate.execute("DELETE FROM runtime_policies");
        jdbcTemplate.execute("DELETE FROM waf_rules_persistent");
        jdbcTemplate.execute("DELETE FROM policy_control_state");
        policyKillSwitchService.toggleKillSwitch(false, "test-setup", "Reset to enforcing");
    }

    @Test
    void persistsAndHydratesKillSwitchAndWafBansAcrossRestarts() {
        DynamicWafService firstWaf = new DynamicWafService(null);
        WafBanRule ban = firstWaf.addBan("203.0.113.88", "High-rate scraping", "INC-900", Duration.ofHours(12), "TEST");
        policyKillSwitchService.persistWafBan(ban, "sec-admin");
        policyKillSwitchService.toggleKillSwitch(true, "sec-admin", "Canary latency spike");

        // Simulate new pod startup with fresh in-memory caches
        DynamicWafService restartedWaf = new DynamicWafService(null);
        WorkflowStateService restartedWorkflow = new WorkflowStateService(null);
        PolicyKillSwitchService restartedService = new PolicyKillSwitchService(
            repository, restartedWaf, restartedWorkflow, null, null
        );
        restartedService.hydrateFromPersistentStore();

        assertTrue(restartedService.isShadowMode());
        assertTrue(restartedWaf.getActiveBans().stream().anyMatch(b -> "203.0.113.88".equals(b.ipOrCidr())));
    }

    @Test
    void globalKillSwitchEnablesInstantFailOpenInWorkflowFilter() throws Exception {
        WorkflowStateService wfService = new WorkflowStateService(null);
        WorkflowEnforcementFilter filter = new WorkflowEnforcementFilter(wfService, new ObjectMapper());
        filter.setPolicyKillSwitchService(policyKillSwitchService);

        // 1. Enforcing mode blocks transfer without prerequisite
        MockHttpServletRequest blockedReq = new MockHttpServletRequest("POST", "/api/v1/transfers");
        blockedReq.addHeader("X-Session-ID", "sess-killswitch-test");
        MockHttpServletResponse blockedRes = new MockHttpServletResponse();
        filter.doFilter(blockedReq, blockedRes, (r, s) -> fail("Enforcing mode should block missing prerequisite"));
        assertEquals(403, blockedRes.getStatus());

        // 2. Activate global kill-switch (SHADOW_AUDIT_ONLY)
        policyKillSwitchService.toggleKillSwitch(true, "sec-admin", "Emergency SLA protection");
        MockHttpServletRequest shadowReq = new MockHttpServletRequest("POST", "/api/v1/transfers");
        shadowReq.addHeader("X-Session-ID", "sess-killswitch-test-2");
        MockHttpServletResponse shadowRes = new MockHttpServletResponse();
        filter.doFilter(shadowReq, shadowRes, (r, s) -> ((MockHttpServletResponse) s).setStatus(200));

        assertEquals(200, shadowRes.getStatus());
        assertEquals(PolicyKillSwitchService.MODE_SHADOW, shadowRes.getHeader("X-Aegis-KillSwitch"));
    }

    @Test
    void perRuleRollbackMarksPersistedPolicyRolledBackAndRemovesRule() {
        WorkflowRule customRule = new WorkflowRule(
            "RULE-CANARY-99",
            "POST",
            "^/api/v1/canary/.*$",
            List.of("GET /api/v1/customers"),
            "Canary workflow guard"
        );
        workflowStateService.addRule(customRule);
        policyKillSwitchService.persistRuntimePolicy(
            "RULE-CANARY-99", "WORKFLOW_RULE", "/api/v1/canary/*", "{}", "sec-admin"
        );

        var rollbackResult = policyKillSwitchService.rollbackPolicy("RULE-CANARY-99", "sec-admin", "False positives");
        assertEquals("ROLLED_BACK", rollbackResult.get("status"));
        assertEquals(true, rollbackResult.get("removedFromWorkflow"));
        assertEquals(true, rollbackResult.get("persistedPolicyUpdated"));
        assertFalse(workflowStateService.getRules().stream().anyMatch(r -> "RULE-CANARY-99".equals(r.getId())));
    }

    @Test
    @WithMockUser(roles = "SECURITY_ADMIN")
    void controllerExposesStatusKillSwitchAndRollbackEndpoints() throws Exception {
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(policyControlController).build();

        mockMvc.perform(post("/api/v1/security/policy-control/policies")
                        .contentType("application/json")
                        .content("{\"policyId\":\"POL-UI-1\",\"policyType\":\"WORKFLOW_RULE\",\"targetPattern\":\"/api/v1/orders/*\",\"payloadJson\":\"{}\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policyId").value("POL-UI-1"));

        mockMvc.perform(post("/api/v1/security/policy-control/kill-switch")
                        .contentType("application/json")
                        .content("{\"shadowAuditOnly\":true,\"reason\":\"Draining canary\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enforcementMode").value("SHADOW_AUDIT_ONLY"));

        mockMvc.perform(post("/api/v1/security/policy-control/rollback/POL-UI-1")
                        .contentType("application/json")
                        .content("{\"reason\":\"Rollback test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ROLLED_BACK"));

        mockMvc.perform(get("/api/v1/security/policy-control/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enforcementMode").value("SHADOW_AUDIT_ONLY"));
    }
}
