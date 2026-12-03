package com.aegis.gateway.ratelimit;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Atomic inline L7 rate limiter backed by a Redis Lua script with a thread-safe
 * in-memory fallback when Redis is unavailable.
 */
@Service
public class AtomicRateLimitService {

    private static final String LUA_FIXED_WINDOW =
        "local current = redis.call('INCR', KEYS[1]) " +
        "if current == 1 then " +
        "  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])) " +
        "end " +
        "local ttl = redis.call('TTL', KEYS[1]) " +
        "if ttl < 0 then ttl = tonumber(ARGV[1]) end " +
        "return { current, ttl }";

    private final StringRedisTemplate redisTemplate;
    private final DefaultRedisScript<List> rateLimitScript;
    private final Map<String, RateLimitPolicy> policies = new ConcurrentHashMap<>();
    private final Map<String, LocalWindowCounter> localBuckets = new ConcurrentHashMap<>();

    private final AtomicLong totalEvaluated = new AtomicLong(0);
    private final AtomicLong totalAllowed = new AtomicLong(0);
    private final AtomicLong totalShed = new AtomicLong(0);
    private final AtomicLong fallbackActivations = new AtomicLong(0);
    private final Deque<Map<String, Object>> recentShedEvents = new ConcurrentLinkedDeque<>();

    public AtomicRateLimitService(@Autowired(required = false) StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
        this.rateLimitScript = new DefaultRedisScript<>();
        this.rateLimitScript.setScriptText(LUA_FIXED_WINDOW);
        this.rateLimitScript.setResultType(List.class);

        policies.put("DEFAULT", new RateLimitPolicy("DEFAULT", 120, 60, true));
        policies.put("AUTH", new RateLimitPolicy("AUTH", 20, 60, true));
        policies.put("PUBLIC", new RateLimitPolicy("PUBLIC", 60, 60, true));
        policies.put("ADMIN", new RateLimitPolicy("ADMIN", 300, 60, true));
    }

    public RateLimitDecision evaluate(String clientIp, String subject, String tenantId, String path) {
        totalEvaluated.incrementAndGet();
        String tier = resolveTier(path);
        RateLimitPolicy policy = policies.getOrDefault(tier, policies.get("DEFAULT"));

        if (!policy.enabled() || policy.requestsPerWindow() <= 0) {
            totalAllowed.incrementAndGet();
            long now = Instant.now().getEpochSecond();
            return new RateLimitDecision(true, policy.requestsPerWindow(), policy.requestsPerWindow(), now + 60, 0, "bypass", tier, "DISABLED");
        }

        String identity = (subject != null && !subject.isBlank() && !"anonymousUser".equals(subject))
            ? "sub:" + subject
            : "ip:" + (clientIp != null && !clientIp.isBlank() ? clientIp : "unknown");
        String tenantPrefix = (tenantId != null && !tenantId.isBlank()) ? "tenant:" + tenantId + ":" : "";
        String bucketKey = "aegis:rl:" + tenantPrefix + identity + ":tier:" + tier;

        long count;
        long ttlSeconds;
        String mode;

        if (redisTemplate != null) {
            try {
                @SuppressWarnings("unchecked")
                List<Object> result = redisTemplate.execute(
                    rateLimitScript,
                    List.of(bucketKey),
                    String.valueOf(policy.windowSeconds())
                );
                if (result != null && result.size() >= 2) {
                    count = ((Number) result.get(0)).longValue();
                    ttlSeconds = Math.max(1L, ((Number) result.get(1)).longValue());
                    mode = "REDIS_LUA";
                } else {
                    LocalCounterResult local = incrementLocal(bucketKey, policy.windowSeconds());
                    count = local.count();
                    ttlSeconds = local.ttlSeconds();
                    mode = "LOCAL_FALLBACK";
                    fallbackActivations.incrementAndGet();
                }
            } catch (Exception ex) {
                LocalCounterResult local = incrementLocal(bucketKey, policy.windowSeconds());
                count = local.count();
                ttlSeconds = local.ttlSeconds();
                mode = "LOCAL_FALLBACK";
                fallbackActivations.incrementAndGet();
            }
        } else {
            LocalCounterResult local = incrementLocal(bucketKey, policy.windowSeconds());
            count = local.count();
            ttlSeconds = local.ttlSeconds();
            mode = "LOCAL_FALLBACK";
            fallbackActivations.incrementAndGet();
        }

        long nowEpoch = Instant.now().getEpochSecond();
        long resetEpoch = nowEpoch + ttlSeconds;
        boolean allowed = count <= policy.requestsPerWindow();
        long remaining = Math.max(0L, policy.requestsPerWindow() - count);
        long retryAfter = allowed ? 0L : ttlSeconds;

        if (allowed) {
            totalAllowed.incrementAndGet();
        } else {
            totalShed.incrementAndGet();
            recordShedEvent(bucketKey, tier, path, mode, retryAfter);
        }

        return new RateLimitDecision(
            allowed,
            policy.requestsPerWindow(),
            remaining,
            resetEpoch,
            retryAfter,
            bucketKey,
            tier,
            mode
        );
    }

    public RateLimitPolicy upsertPolicy(RateLimitPolicy policy) {
        String normalizedTier = policy.tier() != null ? policy.tier().trim().toUpperCase(Locale.ROOT) : "DEFAULT";
        RateLimitPolicy clean = new RateLimitPolicy(
            normalizedTier,
            Math.max(1, policy.requestsPerWindow()),
            Math.max(1, policy.windowSeconds()),
            policy.enabled()
        );
        policies.put(normalizedTier, clean);
        return clean;
    }

    public Map<String, Object> getMetrics() {
        Map<String, Object> metrics = new LinkedHashMap<>();
        metrics.put("totalEvaluated", totalEvaluated.get());
        metrics.put("totalAllowed", totalAllowed.get());
        metrics.put("totalShed", totalShed.get());
        metrics.put("fallbackActivations", fallbackActivations.get());
        metrics.put("activeLocalBuckets", localBuckets.size());
        metrics.put("policies", new ArrayList<>(policies.values()));
        metrics.put("recentShedEvents", new ArrayList<>(recentShedEvents));
        return metrics;
    }

    private String resolveTier(String path) {
        if (path == null) {
            return "DEFAULT";
        }
        if (path.startsWith("/api/v1/auth") || path.startsWith("/oauth2")) {
            return "AUTH";
        }
        if (path.startsWith("/api/v1/admin") || path.startsWith("/api/v1/security")) {
            return "ADMIN";
        }
        if (path.startsWith("/api/v1/public")) {
            return "PUBLIC";
        }
        return "DEFAULT";
    }

    private LocalCounterResult incrementLocal(String key, int windowSeconds) {
        long now = Instant.now().getEpochSecond();
        LocalWindowCounter counter = localBuckets.computeIfAbsent(key, k -> new LocalWindowCounter(now + windowSeconds));
        return counter.incrementAndGet(now, windowSeconds);
    }

    private void recordShedEvent(String bucketKey, String tier, String path, String mode, long retryAfter) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("bucketKey", bucketKey);
        event.put("tier", tier);
        event.put("path", path != null ? path : "/");
        event.put("mode", mode);
        event.put("retryAfterSeconds", retryAfter);
        event.put("timestamp", Instant.now().toString());
        recentShedEvents.addFirst(event);
        while (recentShedEvents.size() > 50) {
            recentShedEvents.removeLast();
        }
    }

    private record LocalCounterResult(long count, long ttlSeconds) {}

    private static final class LocalWindowCounter {
        private long windowExpiresAtEpoch;
        private long count;

        private LocalWindowCounter(long windowExpiresAtEpoch) {
            this.windowExpiresAtEpoch = windowExpiresAtEpoch;
            this.count = 0L;
        }

        private synchronized LocalCounterResult incrementAndGet(long nowEpoch, int windowSeconds) {
            if (nowEpoch >= windowExpiresAtEpoch) {
                windowExpiresAtEpoch = nowEpoch + windowSeconds;
                count = 0L;
            }
            count++;
            long ttl = Math.max(1L, windowExpiresAtEpoch - nowEpoch);
            return new LocalCounterResult(count, ttl);
        }
    }
}
