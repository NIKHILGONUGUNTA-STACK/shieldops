package com.aegis.gateway.graph.dto;

import java.util.Map;

public record GraphNode(
    String id,
    NodeType nodeType,
    String label,
    double riskScore,
    String clusterId,
    double centralityScore,
    Map<String, Object> metadata
) {}
