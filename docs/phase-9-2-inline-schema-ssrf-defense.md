# Phase 9.2 — Inline Request Schema Validation, Mass-Assignment & SSRF Defense

**Milestone:** Phase 9.2  
**Status:** `VERIFIED & PRODUCTION READY`  
**Target Area:** `gateway/src/main/java/com/aegis/gateway/validation/`, `frontend/src/app/features/validation-guard/`

---

## 1. Objective & Production Rationale
Out-of-band OpenAPI reconciliation (`Phase 6.3`) detects schema drift *after* requests complete. In production, the gateway must also enforce **inline input protection** against **OWASP API3:2023 (Broken Object Property Level Authorization / Mass Assignment)** and **OWASP API7:2023 (Server-Side Request Forgery — SSRF)** before payloads reach downstream services.

## 2. Technical Design & How It Will Be Built
1. **Inline Schema & Mass-Assignment Guard (`InlineSchemaValidationFilter.java`):**
   - Inspects mutating JSON requests (`POST`, `PUT`, `PATCH`) against declared OpenAPI schema properties (`ApiSpecificationService` / allowlist registry).
   - Rejects unexpected privileged/undeclared properties (e.g., `role`, `isAdmin`, `balance`, `approved`, `tenantTier`) with HTTP `400 Bad Request` (`ERR_MASS_ASSIGNMENT_BLOCKED`) and records a security event.
   - Enforces configurable max request body size (`aegis.validation.max-body-bytes`, default `1048576`).
2. **SSRF Protection (`SsrfGuardService.java`):**
   - Validates URL/webhook/callback fields (`callbackUrl`, `webhookUrl`, `targetUrl`, `redirectUri`) in incoming JSON payloads.
   - Resolves hostnames via `InetAddress` and blocks loopback (`127.0.0.0/8`, `::1`), RFC-1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.169.254`, `fe80::/10`), and non-HTTP(S) schemes (`file://`, `gopher://`).
3. **REST API & Frontend UI (shadcn UI Components):**
   - `GET /api/v1/security/validation/summary` & `POST /api/v1/security/validation/test-url` (`SECURITY_ADMIN` / `SECURITY_ANALYST`).
   - Angular UI panel built strictly with **shadcn-style components** (crisp `#FFFFFF` cards, `#E2E8F0` borders, shadcn badges/toggles/inputs, `400`/`500` typography) to inspect blocked mass-assignment fields and test SSRF URLs.

## 3. Verification Criteria
- Unit tests proving Mass Assignment rejection (`400`), valid payload pass-through (`200`), and SSRF blocking of `169.254.169.254`, `127.0.0.1`, `10.0.0.1`, and `file://`.
- Angular unit tests + clean `ng build`.

## 4. Verification Results
- **Backend (`com.aegis.gateway.validation`):** Implemented `ValidationDecision`, `SsrfGuardService`, `InlineSchemaValidationService`, `InlineSchemaValidationFilter`, and `ValidationController` (`GET /summary`, `POST /test-url`, `POST /test-payload`).
- **Gateway Test Suite:** `mvn.cmd -o -pl gateway test` passed with **499 tests run, 0 failures, 0 errors, 0 skipped** (including 7 tests in `InlineValidationAndSsrfTest`).
- **Frontend UI (shadcn-style):** Implemented `SchemaValidationGuardComponent` at `/validation-guard`, wired `ValidationDecision` / `ValidationSummary` in `security.models.ts`, `SecurityApiService`, and `nav-registry.ts`.
- **Frontend Test & Build:** `npm --prefix frontend test -- --watch=false --browsers=ChromeHeadless` passed **273 / 273** specs; `npm --prefix frontend run build` succeeded cleanly.
