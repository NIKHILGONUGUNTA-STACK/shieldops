# Phase 9.4 — Enforced East-West mTLS & Zero-Trust Service Identity

**Milestone:** Phase 9.4  
**Status:** `PLANNED`  
**Target Area:** `infrastructure/helm/aegis/templates/`, `gateway/src/main/java/com/aegis/gateway/security/`

---

## 1. Objective & Production Rationale
Edge OAuth2 JWT validation secures north-south ingress, but in production **east-west microservice communication** (`gateway -> customer/account/transaction`) must prevent pod-to-pod impersonation, header spoofing, and direct backend bypasses.

## 2. Technical Design & How It Will Be Built
1. **Kubernetes / Istio Strict mTLS & Least-Privilege Mesh Policies:**
   - `infrastructure/helm/aegis/templates/mtls-peer-authentication.yaml`: Enforces `PeerAuthentication` mode `STRICT` across the `aegis` namespace.
   - `infrastructure/helm/aegis/templates/authorization-policy.yaml`: Restricts downstream services (`customer-service`, `account-service`, `transaction-service`) to accept traffic **only** from the `aegis-gateway` SPIFFE identity (`cluster.local/ns/aegis/sa/aegis-gateway`).
2. **Application-Layer Zero-Trust Attestation (`ZeroTrustMeshFilter.java`):**
   - Validates `X-Forwarded-Client-Cert` (XFCC) / SPIFFE SAN headers alongside `InternalTrustAttestationFilter` HMAC signatures on internal service boundaries.
   - Rejects unattested internal calls when strict mesh mode is enabled (`aegis.mesh.strict-mtls=true`).
3. **Verification & UI (shadcn UI Components):**
   - `GET /api/v1/security/mesh/mtls-status` returning active SPIFFE trust domain, strict mode state, and verified east-west peers, rendered in a clean shadcn-style Zero-Trust Mesh Status card.
   - Python manifest verification tests (`simulation/tests/test_kubernetes_manifests.py`) + Java filter unit tests.

## 3. Verification Criteria
- All Helm/Istio mTLS & `AuthorizationPolicy` manifests validated by `pytest`; Java filter tests pass for valid SPIFFE SAN vs. spoofed/missing cert rejection (`403`).
