package com.aegis.gateway.protocol;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * REST endpoints for GraphQL AST and gRPC Protobuf protocol inspection.
 */
@RestController
@RequestMapping("/api/v1/security/protocol")
public class ProtocolInspectionController {

    private final GraphQlInspectorService graphQlInspector;
    private final GrpcInspectorService grpcInspector;

    public ProtocolInspectionController(
            GraphQlInspectorService graphQlInspector,
            GrpcInspectorService grpcInspector) {
        this.graphQlInspector = graphQlInspector;
        this.grpcInspector = grpcInspector;
    }

    @PostMapping("/graphql/inspect")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<GraphQlAstResult> inspectGraphQl(@RequestBody Map<String, Object> payload) {
        String query = payload != null && payload.get("query") != null ? payload.get("query").toString() : "";
        return ResponseEntity.ok(graphQlInspector.inspect(query));
    }

    @PostMapping("/grpc/inspect")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<GrpcMetadataResult> inspectGrpc(@RequestBody Map<String, Object> payload) {
        String path = payload != null && payload.get("path") != null ? payload.get("path").toString() : "";
        String contentType = payload != null && payload.get("contentType") != null
            ? payload.get("contentType").toString() : "application/grpc";
        byte[] frameBytes = new byte[0];
        if (payload != null && payload.get("frameBase64") != null) {
            String b64 = payload.get("frameBase64").toString();
            if (!b64.isBlank()) {
                frameBytes = Base64.getDecoder().decode(b64);
            }
        }
        return ResponseEntity.ok(grpcInspector.inspect(path, contentType, frameBytes));
    }

    @GetMapping("/summary")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<Map<String, Object>> summary() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.putAll(graphQlInspector.getSummaryMetrics());
        out.putAll(grpcInspector.getSummaryMetrics());
        return ResponseEntity.ok(out);
    }
}
