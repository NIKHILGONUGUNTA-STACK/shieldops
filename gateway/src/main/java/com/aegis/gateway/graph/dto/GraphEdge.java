package com.aegis.gateway.graph.dto;

import java.time.Instant;
import java.util.Map;

public record GraphEdge(
    String id,
    String source,
    String target,
    EdgeType edgeType,
    double weight,
    int eventCount,
    Instant lastObservedAt,
    Map<String, Object> metadata
) {}
