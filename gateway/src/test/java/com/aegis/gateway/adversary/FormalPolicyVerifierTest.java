package com.aegis.gateway.adversary;

import com.aegis.gateway.workflow.WorkflowRule;
import com.aegis.gateway.workflow.WorkflowStateService;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FormalPolicyVerifierTest {

    @Test
    void validCandidatePassesAllFormalProofChecks() {
        WorkflowStateService ws = new WorkflowStateService(null);
        FormalPolicyVerifier verifier = new FormalPolicyVerifier(ws);

        CandidatePolicy valid = new CandidatePolicy(
            "CAND-VALID-01",
            "RULE-WF-BENEFICIARY-01",
            "POST",
            "^/(api/v1/)?beneficiaries(/.*)?$",
            List.of("GET /api/v1/accounts", "GET /api/v1/customers/{id}"),
            "Valid beneficiary prerequisite",
            0.95, 20, 0, 0.0, "SAFE_FOR_PROMOTION",
            Instant.now(), null, "ADV-CAMP-001"
        );

        PolicyVerificationResult res = verifier.verify(valid);
        assertTrue(res.passed());
        assertTrue(res.regexSafe());
        assertTrue(res.cycleFree());
        assertTrue(res.slaNonInterferenceVerified());
        assertTrue(res.noShadowConflict());
        assertTrue(res.violations().isEmpty());
    }

    @Test
    void redosPatternFailsRegexSafety() {
        WorkflowStateService ws = new WorkflowStateService(null);
        FormalPolicyVerifier verifier = new FormalPolicyVerifier(ws);

        CandidatePolicy redos = new CandidatePolicy(
            "CAND-REDOS-01",
            "RULE-WF-REDOS",
            "POST",
            "^/(a+)+$",
            List.of("GET /api/v1/accounts"),
            "Nested quantifier ReDoS",
            0.9, 10, 0, 0.0, "EVALUATING",
            Instant.now(), null, "ADV-1"
        );

        PolicyVerificationResult res = verifier.verify(redos);
        assertFalse(res.passed());
        assertFalse(res.regexSafe());
        assertTrue(res.violations().contains("REGEX_REDOS_HAZARD"));
    }

    @Test
    void circularPrerequisiteCausesCycleDetectionFailure() {
        WorkflowStateService ws = new WorkflowStateService(null);
        FormalPolicyVerifier verifier = new FormalPolicyVerifier(ws);

        // Existing rule RULE-WF-TRANSFER-01: POST ^/(api/v1/)?(transactions|transfers)(/.*)?$ requires GET /api/v1/accounts
        // Candidate creates a cycle: GET /api/v1/accounts requires POST /api/v1/transfers
        CandidatePolicy cyclic = new CandidatePolicy(
            "CAND-CYCLE-01",
            "RULE-WF-CYCLE",
            "GET",
            "^/api/v1/accounts$",
            List.of("GET /api/v1/customers/{id}", "POST /api/v1/transfers"),
            "Circular dependency",
            0.9, 10, 0, 0.0, "EVALUATING",
            Instant.now(), null, "ADV-1"
        );

        PolicyVerificationResult res = verifier.verify(cyclic);
        assertFalse(res.passed());
        assertFalse(res.cycleFree());
        assertTrue(res.violations().contains("WORKFLOW_CYCLE_DETECTED"));
    }

    @Test
    void blockingHealthEndpointFailsSlaNonInterference() {
        WorkflowStateService ws = new WorkflowStateService(null);
        FormalPolicyVerifier verifier = new FormalPolicyVerifier(ws);

        CandidatePolicy blocksHealth = new CandidatePolicy(
            "CAND-SLA-01",
            "RULE-WF-SLA",
            "GET",
            "^/actuator/.*$",
            List.of("GET /api/v1/accounts"),
            "Accidentally blocks actuator health",
            0.9, 10, 0, 0.0, "EVALUATING",
            Instant.now(), null, "ADV-1"
        );

        PolicyVerificationResult res = verifier.verify(blocksHealth);
        assertFalse(res.passed());
        assertFalse(res.slaNonInterferenceVerified());
        assertTrue(res.violations().stream().anyMatch(v -> v.startsWith("SLA_NON_INTERFERENCE_VIOLATION")));
    }

    @Test
    void contradictoryRuleWithDisjointPredecessorsFailsConflictCheck() {
        WorkflowStateService ws = new WorkflowStateService(null);
        ws.addRule(new WorkflowRule(
            "RULE-EXISTING",
            "POST",
            "^/api/v1/cards$",
            List.of("GET /api/v1/accounts"),
            "Existing card rule"
        ));
        FormalPolicyVerifier verifier = new FormalPolicyVerifier(ws);

        CandidatePolicy conflicting = new CandidatePolicy(
            "CAND-CONFLICT-01",
            "RULE-NEW-CARDS",
            "POST",
            "^/api/v1/cards$",
            List.of("GET /api/v1/statements"),
            "Conflicting disjoint prerequisite",
            0.9, 10, 0, 0.0, "EVALUATING",
            Instant.now(), null, "ADV-1"
        );

        PolicyVerificationResult res = verifier.verify(conflicting);
        assertFalse(res.passed());
        assertFalse(res.noShadowConflict());
        assertTrue(res.violations().stream().anyMatch(v -> v.startsWith("CONFLICTING_RULE_DISJOINT_PREDECESSORS")));
    }

    @Test
    void synthesizerAndControllerExposeFormalVerification() {
        WorkflowStateService ws = new WorkflowStateService(null);
        AdversaryCampaignService camp = new AdversaryCampaignService(ws);
        PolicySynthesizerService synth = new PolicySynthesizerService(ws, camp);
        AdversaryController ctrl = new AdversaryController(camp, synth);

        ResponseEntity<PolicyVerificationResult> resp = ctrl.verifyCandidate("CAND-POL-001");
        assertEquals(200, resp.getStatusCode().value());
        assertNotNull(resp.getBody());
        assertTrue(resp.getBody().passed());
    }
}
