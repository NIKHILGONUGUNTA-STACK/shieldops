package com.aegis.gateway.audit;

public record AuditLedgerEntry(
    Long id,
    Long seqIndex,
    String actor,
    String action,
    String target,
    String payloadSummary,
    String prevHash,
    String entryHash,
    String createdAtIso
) {
}
