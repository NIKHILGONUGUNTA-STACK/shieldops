# Phase 8.5 — GraphQL & gRPC Protocol Inspection Engine

**Milestone:** Phase 8.5  
**Date:** 2026-11-30  
**Status:** `VERIFIED & PRODUCTION READY`  
**Package:** `gateway/src/main/java/com/aegis/gateway/protocol/`

---

## 1. Objective & Scope

Phase 8.5 extends Aegis beyond REST/JSON inspection to cover **GraphQL** and **gRPC / HTTP2 Protobuf** traffic at the gateway tier without introducing external heavy parser dependencies or blocking inline transaction paths.

## 2. Implemented Components

1. **`ProtocolType.java`**: Enumerates supported wire protocols (`REST`, `GRAPHQL`, `GRPC`).
2. **`GraphQlInspectorService.java` & `GraphQlAstResult.java`**:
   - Lexical/AST inspection ignoring braces inside string literals and `#` comments.
   - Detects deep nested query bombing (`GRAPHQL_DEPTH_EXCEEDED`, configurable `max-depth: 6`).
   - Detects batched alias IDOR amplification (`GRAPHQL_ALIAS_BATCH_IDOR`, configurable `max-aliases: 10`) and JSON query array batching (`GRAPHQL_BATCH_AMPLIFICATION`).
   - Detects introspection abuse (`__schema`, `__type` → `GRAPHQL_INTROSPECTION_ABUSE`) and excessive query complexity (`GRAPHQL_COMPLEXITY_EXCEEDED`).
   - Extracts object identifiers (`id`, `customerId`, `accountId`, `userId`, `resourceId`) for downstream correlation.
3. **`GrpcInspectorService.java` & `GrpcMetadataResult.java`**:
   - Parses `/package.Service/Method` routes (`GRPC_MALFORMED_PATH` on invalid paths).
   - Decodes 5-byte gRPC length-prefixed frames (`[compressed:1B][length:4B BE][protobuf payload]`) and extracts Protobuf wire-format field tags (`varint`, `fixed64`, `bytes`, `fixed32`) without requiring compiled `.proto` descriptors.
   - Flags truncated frames (`GRPC_TRUNCATED_FRAME`), oversized frames (`GRPC_OVERSIZED_FRAME`), invalid compression flags, and malformed wire types (`GRPC_INVALID_WIRE_TYPE`).
4. **`TelemetryFilter.java` Integration**:
   - Optional non-blocking enrichment for `/graphql` and `application/grpc*` requests, populating `resourceType`, `resourceId`, and `anomalyFlags`.
5. **`ProtocolInspectionController.java`** (`/api/v1/security/protocol`, RBAC: `SECURITY_ADMIN`, `SECURITY_ANALYST`):
   - `POST /api/v1/security/protocol/graphql/inspect`
   - `POST /api/v1/security/protocol/grpc/inspect`
   - `GET /api/v1/security/protocol/summary`

## 3. Verification

- **`ProtocolInspectionTest.java`:** **7 / 7 passing (100% SUCCESS)** covering benign GraphQL, depth bombing, alias batch IDOR, introspection + string-literal safety, valid Protobuf wire-tag decoding, oversized/invalid gRPC frames, and controller summary endpoints.
