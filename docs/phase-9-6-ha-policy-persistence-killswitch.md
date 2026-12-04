# Phase 9.6 — Persistent HA Policy State & Canary Kill-Switch Rollback

**Milestone:** Phase 9.6  
**Status:** `VERIFIED & PRODUCTION READY`  
**Target Area:** `gateway/src/main/java/com/aegis/gateway/policycontrol/`, `gateway/src/main/resources/db/migration/V13__ha_policy_persistence.sql`, `frontend/src/app/features/policy-killswitch/`

---

## 1. Objective & Production Rationale
In-memory policy stores (`DynamicWafService`, `WorkflowStateService`, `PolicySynthesizerService`) lose runtime-promoted rules or dynamic bans on pod restart and lack an instant **emergency kill-switch** if an automated or synthesized rule causes production SLA regressions.

## 2. Technical Design & How It Will Be Built
1. **Persistent HA Policy Store (Flyway `V13__ha_policy_persistence.sql`):**
   - Persists active WAF bans, promoted `WorkflowRule`s, and `CandidatePolicy` states in PostgreSQL (`security_data.runtime_policies`, `security_data.waf_rules_persistent`) with JDBC repository backing.
   - Hydrates gateway in-memory caches on startup (`@PostConstruct`) and broadcasts updates across gateway pods via Redis Pub/Sub (`aegis:policy:sync`).
2. **Global & Per-Rule Canary Kill-Switch (`PolicyKillSwitchService.java`):**
   - **Global Enforcement Kill-Switch:** Instantaneously switches all dynamic WAF bans and synthesized workflow guards to `SHADOW_AUDIT_ONLY` (fail-open for business SLAs while preserving telemetry) without restarting containers.
   - **Per-Rule Rollback:** Reverts any promoted `WorkflowRule` to `ROLLED_BACK` and removes it from active edge evaluation across all cluster nodes.
3. **REST API & Frontend UI (shadcn UI Components):**
   - `GET /api/v1/security/policy-control/status`, `POST /api/v1/security/policy-control/kill-switch`, `POST /api/v1/security/policy-control/rollback/{ruleId}` (`SECURITY_ADMIN`).
   - Angular **shadcn-style Emergency Kill-Switch & Policy Rollback** console card with confirmation dialog, live mode badge (`ENFORCING` vs. `SHADOW_AUDIT_ONLY`), and one-click rule rollback.

## 3. Verification Criteria
- Unit/integration tests verifying DB persistence hydration, instant global kill-switch fail-open behavior, per-rule rollback, and Angular shadcn UI tests + `ng build`.

## 4. Verification Results
- **Backend (`com.aegis.gateway.policycontrol` + Flyway `V13`):** Implemented `V13__ha_policy_persistence.sql`, `PersistentPolicyRepository`, `PolicyKillSwitchService` (startup hydration, Redis Pub/Sub `aegis:policy:sync`, global `SHADOW_AUDIT_ONLY` fail-open integrated with `WorkflowEnforcementFilter`, and per-rule rollback with `WorkflowStateService.removeRuleById` / `DynamicWafService.removeBan`), and `PolicyControlController` (`GET /status`, `POST /kill-switch`, `POST /rollback/{ruleId}`, `POST /policies`).
- **Gateway Test Suite:** `mvn.cmd -o -pl gateway clean test` passed with **513 tests run, 0 failures, 0 errors, 0 skipped** (including 4 tests in `PolicyKillSwitchAndPersistenceTest`).
- **Frontend UI (shadcn-style):** Implemented `PolicyKillSwitchComponent` at `/policy-killswitch`, wired `PolicyControlStatus` / `PolicyRollbackResult` in `security.models.ts`, `SecurityApiService`, `app.routes.ts`, and `nav-registry.ts`.
- **Frontend Test & Build:** `npm --prefix frontend test -- --watch=false --browsers=ChromeHeadless` passed **284 / 284** specs; `npm --prefix frontend run build` succeeded cleanly.
