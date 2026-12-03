package com.aegis.gateway.ratelimit;

public record RateLimitDecision(
    boolean allowed,
    long limit,
    long remaining,
    long resetEpochSeconds,
    long retryAfterSeconds,
    String bucketKey,
    String tier,
    String mode
) {
}
