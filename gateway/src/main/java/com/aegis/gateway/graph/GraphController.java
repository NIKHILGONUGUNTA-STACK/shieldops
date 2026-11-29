package com.aegis.gateway.graph;

import com.aegis.gateway.graph.dto.*;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping(value = {"/api/v1/security/graph", "/security/graph"}, produces = MediaType.APPLICATION_JSON_VALUE)
public class GraphController {

    private final GraphIntelligenceService graphService;

    public GraphController(GraphIntelligenceService graphService) {
        this.graphService = graphService;
    }

    @GetMapping("/topology")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST', 'SECURITY_ADMIN')")
    public ResponseEntity<SecurityGraphTopology> getTopology() {
        return ResponseEntity.ok(graphService.getTopology());
    }

    @GetMapping("/syndicates")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST', 'SECURITY_ADMIN')")
    public ResponseEntity<List<SyndicateCluster>> getSyndicates() {
        return ResponseEntity.ok(graphService.getSyndicates());
    }

    @GetMapping("/blast-radius/{nodeId}")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST', 'SECURITY_ADMIN')")
    public ResponseEntity<BlastRadiusReport> getBlastRadius(
            @PathVariable("nodeId") String nodeId,
            @RequestParam(name = "maxDepth", defaultValue = "3") int maxDepth) {
        return ResponseEntity.ok(graphService.getBlastRadius(nodeId, maxDepth));
    }

    @PostMapping(value = "/syndicates/{clusterId}/quarantine", consumes = MediaType.APPLICATION_JSON_VALUE)
    @PreAuthorize("hasRole('SECURITY_ADMIN')")
    public ResponseEntity<Void> quarantineSyndicate(
            @PathVariable("clusterId") String clusterId,
            @RequestBody(required = false) QuarantineClusterRequest request) {
        QuarantineClusterRequest req = request != null ? request : new QuarantineClusterRequest(null, true, true);
        boolean success = graphService.quarantineCluster(clusterId, req);
        if (!success) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.noContent().build();
    }
}
