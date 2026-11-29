package com.aegis.gateway.graph.dto;

import java.time.Instant;
import java.util.List;

public record SecurityGraphTopology(
    List<GraphNode> nodes,
    List<GraphEdge> edges,
    List<SyndicateCluster> clusters,
    int totalNodes,
    int totalEdges,
    int totalClusters,
    Instant analyzedAt
) {}
