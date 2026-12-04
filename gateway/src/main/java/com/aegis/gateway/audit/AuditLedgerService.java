package com.aegis.gateway.audit;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Append-only SHA-256 hash-chained audit ledger for administrative and SOAR actions.
 */
@Service
public class AuditLedgerService {

    public static final String GENESIS_HASH =
        "0000000000000000000000000000000000000000000000000000000000000000";

    private final AuditLedgerRepository repository;

    public AuditLedgerService(AuditLedgerRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public synchronized AuditLedgerEntry appendEntry(
            String actor,
            String action,
            String target,
            String payloadSummary) {
        Optional<AuditLedgerEntry> latest = repository.findTopByOrderBySeqIndexDesc();
        long nextSeq = latest.map(e -> e.seqIndex() + 1L).orElse(1L);
        String prevHash = latest.map(AuditLedgerEntry::entryHash).orElse(GENESIS_HASH);
        String cleanActor = actor != null && !actor.isBlank() ? actor : "system";
        String cleanAction = action != null && !action.isBlank() ? action : "UNKNOWN_ACTION";
        String cleanTarget = target != null && !target.isBlank() ? target : "-";
        String cleanPayload = LogSanitizer.sanitize(payloadSummary);
        String createdAtIso = Instant.now().toString();

        String entryHash = computeEntryHash(
            nextSeq, prevHash, cleanActor, cleanAction, cleanTarget, cleanPayload, createdAtIso
        );

        AuditLedgerEntry entry = new AuditLedgerEntry(
            null, nextSeq, cleanActor, cleanAction, cleanTarget, cleanPayload, prevHash, entryHash, createdAtIso
        );
        return repository.save(entry);
    }

    @Transactional(readOnly = true)
    public ChainVerificationResult verifyChainIntegrity() {
        List<AuditLedgerEntry> entries = repository.findAllByOrderBySeqIndexAsc();
        if (entries.isEmpty()) {
            return new ChainVerificationResult(
                "INTACT", 0, 0, null, GENESIS_HASH,
                "Audit ledger is empty (genesis state verified).", Instant.now().toString()
            );
        }

        String expectedPrevHash = GENESIS_HASH;
        long expectedSeq = 1L;
        long verified = 0L;

        for (AuditLedgerEntry entry : entries) {
            if (!entry.seqIndex().equals(expectedSeq)) {
                return new ChainVerificationResult(
                    "TAMPER_DETECTED", verified, entries.size(), entry.seqIndex(), entry.entryHash(),
                    "Sequence gap detected at seqIndex " + entry.seqIndex() + " (expected " + expectedSeq + ").",
                    Instant.now().toString()
                );
            }
            if (!expectedPrevHash.equals(entry.prevHash())) {
                return new ChainVerificationResult(
                    "TAMPER_DETECTED", verified, entries.size(), entry.seqIndex(), entry.entryHash(),
                    "Previous hash link mismatch at seqIndex " + entry.seqIndex() + ".",
                    Instant.now().toString()
                );
            }
            String recomputed = computeEntryHash(
                entry.seqIndex(),
                entry.prevHash(),
                entry.actor(),
                entry.action(),
                entry.target(),
                entry.payloadSummary(),
                entry.createdAtIso()
            );
            if (!recomputed.equals(entry.entryHash())) {
                return new ChainVerificationResult(
                    "TAMPER_DETECTED", verified, entries.size(), entry.seqIndex(), entry.entryHash(),
                    "Cryptographic hash mismatch at seqIndex " + entry.seqIndex() + " (row modified out-of-band).",
                    Instant.now().toString()
                );
            }
            expectedPrevHash = entry.entryHash();
            expectedSeq++;
            verified++;
        }

        return new ChainVerificationResult(
            "INTACT", verified, entries.size(), null, expectedPrevHash,
            "All " + verified + " ledger entries verified with intact SHA-256 chain.",
            Instant.now().toString()
        );
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getLedgerSummary() {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("verification", verifyChainIntegrity());
        summary.put("entries", repository.findTop20ByOrderBySeqIndexDesc());
        return summary;
    }

    public static String computeEntryHash(
            long seqIndex,
            String prevHash,
            String actor,
            String action,
            String target,
            String payloadSummary,
            String createdAtIso) {
        String canonical = seqIndex + "|" + prevHash + "|" + actor + "|" + action + "|"
            + target + "|" + payloadSummary + "|" + createdAtIso;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public record ChainVerificationResult(
        String status,
        long verifiedCount,
        long totalEntries,
        Long tamperedSeqIndex,
        String latestHash,
        String message,
        String verifiedAt
    ) {}
}
