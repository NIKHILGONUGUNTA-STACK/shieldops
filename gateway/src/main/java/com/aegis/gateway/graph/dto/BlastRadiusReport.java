package com.aegis.gateway.graph.dto;

import java.util.List;

public record BlastRadiusReport(
    String seedNodeId,
    NodeType seedNodeType,
    int totalReachableNodes,
    List<String> reachableAccounts,
    double estimatedFinancialExposureUsd,
    double estimatedFinancialExposureInr,
    List<String> compromisedEntities,
    int maxHopDepth,
    List<String> quarantineCandidateNodeIds
) {}
