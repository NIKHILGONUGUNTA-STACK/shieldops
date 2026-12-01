package com.aegis.gateway.adversary;

import java.time.Instant;
import java.util.List;

/**
 * Formal verification and SLA non-interference proof result for a candidate policy.
 */
public record PolicyVerificationResult(
    String candidateId,
    String ruleId,
    boolean passed,
    boolean regexSafe,
    boolean cycleFree,
    boolean slaNonInterferenceVerified,
    boolean noShadowConflict,
    List<String> violations,
    String proofSummary,
    Instant verifiedAt
) {}
