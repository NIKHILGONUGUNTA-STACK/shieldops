package com.aegis.gateway.protocol;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ProtocolInspectionTest {

    @Test
    void graphQlBenignQueryPassesWithZeroViolations() {
        GraphQlInspectorService svc = new GraphQlInspectorService(6, 10, 100);
        String query = "query GetCustomer { customer(id: \"cust-101\") { id name accounts { iban } } }";
        GraphQlAstResult res = svc.inspect(query);

        assertEquals("QUERY", res.operationType());
        assertEquals("GetCustomer", res.operationName());
        assertEquals(3, res.maxDepth());
        assertEquals(0, res.aliasCount());
        assertFalse(res.introspectionDetected());
        assertTrue(res.extractedIds().contains("cust-101"));
        assertTrue(res.violations().isEmpty());
        assertEquals(0.0, res.riskScore());
    }

    @Test
    void graphQlDeepNestedQueryTriggersDepthExceeded() {
        GraphQlInspectorService svc = new GraphQlInspectorService(4, 10, 100);
        String deepQuery = "query Bomb { a { b { c { d { e { f { id } } } } } } }";
        GraphQlAstResult res = svc.inspect(deepQuery);

        assertEquals(7, res.maxDepth());
        assertTrue(res.violations().contains("GRAPHQL_DEPTH_EXCEEDED"));
        assertTrue(res.riskScore() > 0.0);
    }

    @Test
    void graphQlAliasBatchIdorTriggersViolation() {
        GraphQlInspectorService svc = new GraphQlInspectorService(6, 4, 100);
        String batch = "query Harvest { "
            + "a1: customer(id: \"1\") { name } "
            + "a2: customer(id: \"2\") { name } "
            + "a3: customer(id: \"3\") { name } "
            + "a4: customer(id: \"4\") { name } "
            + "a5: customer(id: \"5\") { name } "
            + "}";
        GraphQlAstResult res = svc.inspect(batch);

        assertEquals(5, res.aliasCount());
        assertTrue(res.violations().contains("GRAPHQL_ALIAS_BATCH_IDOR"));
        assertEquals(5, res.extractedIds().size());
    }

    @Test
    void graphQlIntrospectionAndStringLiteralSafety() {
        GraphQlInspectorService svc = new GraphQlInspectorService(6, 10, 100);
        String q1 = "query Safe { item(note: \"{{{ignored}}}\") { id } } # { ignored comment }";
        GraphQlAstResult r1 = svc.inspect(q1);
        assertEquals(2, r1.maxDepth());
        assertTrue(r1.violations().isEmpty());

        String q2 = "query Introspect { __schema { types { name } } }";
        GraphQlAstResult r2 = svc.inspect(q2);
        assertTrue(r2.introspectionDetected());
        assertTrue(r2.violations().contains("GRAPHQL_INTROSPECTION_ABUSE"));
    }

    @Test
    void grpcValidProtobufFrameDecodesWireTags() {
        GrpcInspectorService svc = new GrpcInspectorService(1048576, 120);
        // Protobuf payload: field 1 varint (0x08, 0x96, 0x01 = 150), field 2 string "abc" (0x12, 0x03, 'a', 'b', 'c')
        byte[] proto = new byte[]{0x08, (byte) 0x96, 0x01, 0x12, 0x03, 'a', 'b', 'c'};
        ByteBuffer frame = ByteBuffer.allocate(5 + proto.length);
        frame.put((byte) 0); // uncompressed
        frame.putInt(proto.length);
        frame.put(proto);

        GrpcMetadataResult res = svc.inspect("/com.aegis.LedgerService/GetBalance", "application/grpc", frame.array());
        assertEquals("com.aegis.LedgerService", res.serviceName());
        assertEquals("GetBalance", res.methodName());
        assertFalse(res.compressed());
        assertEquals(proto.length, res.declaredFrameLengthBytes());
        assertTrue(res.decodedWireTags().contains("f1:varint"));
        assertTrue(res.decodedWireTags().contains("f2:bytes"));
        assertTrue(res.violations().isEmpty());
        assertEquals(0.0, res.riskScore());
    }

    @Test
    void grpcDetectsMalformedPathOversizedAndInvalidWireType() {
        GrpcInspectorService svc = new GrpcInspectorService(16, 120);

        ByteBuffer oversized = ByteBuffer.allocate(5 + 4);
        oversized.put((byte) 0);
        oversized.putInt(1024); // > max 16
        oversized.put(new byte[]{0x08, 0x01, 0x0F, 0x00}); // 0x0F = field 1 wireType 7 (invalid)

        GrpcMetadataResult res = svc.inspect("/InvalidPathOnly", "application/grpc+proto", oversized.array());
        assertTrue(res.violations().contains("GRPC_MALFORMED_PATH"));
        assertTrue(res.violations().contains("GRPC_OVERSIZED_FRAME"));
        assertTrue(res.violations().contains("GRPC_INVALID_WIRE_TYPE"));
        assertTrue(res.riskScore() > 0.5);
    }

    @Test
    void controllerInspectsGraphQlGrpcAndReportsSummary() {
        GraphQlInspectorService gql = new GraphQlInspectorService(6, 10, 100);
        GrpcInspectorService grpc = new GrpcInspectorService(1048576, 120);
        ProtocolInspectionController ctrl = new ProtocolInspectionController(gql, grpc);

        ResponseEntity<GraphQlAstResult> gqlResp = ctrl.inspectGraphQl(Map.of(
            "query", "query { __schema { queryType { name } } }"
        ));
        assertEquals(200, gqlResp.getStatusCode().value());
        assertTrue(gqlResp.getBody().introspectionDetected());

        byte[] proto = "hi".getBytes(StandardCharsets.UTF_8);
        ByteBuffer frame = ByteBuffer.allocate(5 + 4);
        frame.put((byte) 0).putInt(4).put((byte) 0x0A).put((byte) 0x02).put(proto);
        ResponseEntity<GrpcMetadataResult> grpcResp = ctrl.inspectGrpc(Map.of(
            "path", "/pkg.AccountService/Fetch",
            "frameBase64", Base64.getEncoder().encodeToString(frame.array())
        ));
        assertEquals(200, grpcResp.getStatusCode().value());
        assertEquals("pkg.AccountService", grpcResp.getBody().serviceName());

        ResponseEntity<Map<String, Object>> summary = ctrl.summary();
        assertEquals(1L, summary.getBody().get("totalGraphQlInspected"));
        assertEquals(1L, summary.getBody().get("totalGrpcInspected"));
        assertEquals(1L, summary.getBody().get("introspectionAlerts"));
    }
}
