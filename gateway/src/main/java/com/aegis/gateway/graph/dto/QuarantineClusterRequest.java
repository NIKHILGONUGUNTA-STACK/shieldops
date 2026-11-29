package com.aegis.gateway.graph.dto;

public record QuarantineClusterRequest(
    String reason,
    boolean banIps,
    boolean revokeTokens
) {
    public QuarantineClusterRequest {
        if (reason == null || reason.isBlank()) {
            reason = "Quarantined via Aegis Graph Syndicate Threat Intelligence";
        }
    }
}
