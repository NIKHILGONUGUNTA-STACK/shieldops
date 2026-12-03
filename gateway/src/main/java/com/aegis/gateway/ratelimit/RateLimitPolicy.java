package com.aegis.gateway.ratelimit;

public record RateLimitPolicy(
    String tier,
    int requestsPerWindow,
    int windowSeconds,
    boolean enabled
) {
}
