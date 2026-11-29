package com.aegis.gateway.graph.dto;

import java.time.Instant;
import java.util.List;

public record SyndicateCluster(
    String id,
    String name,
    double riskScore,
    List<String> nodeIds,
    String primaryThreatVector,
    int distinctIps,
    int distinctAccounts,
    double totalFinancialVolumeUsd,
    double totalFinancialVolumeInr,
    boolean quarantined,
    Instant detectedAt
) {}
