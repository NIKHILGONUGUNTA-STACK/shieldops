# Phase 9.3 — Atomic Inline Rate Limiting & L7 Bot/Burst Protection

**Milestone:** Phase 9.3  
**Status:** `VERIFIED & PRODUCTION READY`  
**Target Area:** `gateway/src/main/java/com/aegis/gateway/ratelimit/`, `frontend/src/app/features/rate-limit-guard/`

---

## 1. Objective & Production Rationale
Out-of-band sliding windows (`120 s / 600 s`) detect low-and-slow scraping asynchronously, but production APIs also face **high-volume L7 bursts, DDoS floods, and credential-stuffing spikes** that must be shed *inline* before downstream services saturate.

## 2. Technical Design & How It Will Be Built
1. **Atomic Redis Lua Token-Bucket / Sliding-Window Limiter (`AtomicRateLimitService.java`):**
   - Executes an atomic Redis Lua script (`EVALSHA` / `DefaultRedisScript`) per request key (`ip:{ip}`, `sub:{sub}`, `tenant:{tenantId}:{route}`) to guarantee race-free distributed counting across gateway replicas.
   - Includes a thread-safe in-memory `ConcurrentHashMap` token-bucket fallback when Redis is unavailable (never failing open silently without telemetry).
2. **Gateway Edge Filter (`EdgeRateLimitFilter.java`):**
   - Runs before downstream routing (`Ordered.HIGHEST_PRECEDENCE + 20`).
   - Injects standard headers (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`).
   - On quota exhaustion, returns HTTP `429 Too Many Requests` with `Retry-After` and emits a structured rate-limit telemetry event.
3. **REST API & Frontend UI (shadcn UI Components):**
   - `GET /api/v1/security/ratelimit/metrics` & `POST /api/v1/security/ratelimit/policies` (`SECURITY_ADMIN`).
   - Angular **shadcn-style Rate Limit & Burst Protection** card/drawer showing live `429` shed counts, active IP/subject buckets, and configurable per-tier limits.

## 3. Verification Criteria
- Unit tests verifying atomic concurrency counting, `429` + `Retry-After` response headers, Redis-down in-memory fallback, and Angular UI/build pass.

## 4. Verification Results
- **Backend (`com.aegis.gateway.ratelimit`):** Implemented `RateLimitDecision`, `RateLimitPolicy`, `AtomicRateLimitService` (atomic Redis Lua script + thread-safe in-memory `ConcurrentHashMap` fallback), `EdgeRateLimitFilter` (`429` + `Retry-After` + `X-RateLimit-*` headers), and `RateLimitController` (`GET /metrics`, `POST /policies`, `POST /probe`).
- **Gateway Test Suite:** `mvn.cmd -o -pl gateway test` passed with **503 tests run, 0 failures, 0 errors, 0 skipped** (including 4 concurrency/Lua/filter/controller tests in `AtomicRateLimitTest`).
- **Frontend UI (shadcn-style):** Implemented `RateLimitGuardComponent` at `/rate-limit-guard`, wired `RateLimitPolicy` / `RateLimitDecision` / `RateLimitMetrics` in `security.models.ts`, `SecurityApiService`, and `nav-registry.ts`.
- **Frontend Test & Build:** `npm --prefix frontend test -- --watch=false --browsers=ChromeHeadless` passed **276 / 276** specs; `npm --prefix frontend run build` succeeded cleanly.
