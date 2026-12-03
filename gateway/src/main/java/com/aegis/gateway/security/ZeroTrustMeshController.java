package com.aegis.gateway.security;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/security/mesh")
public class ZeroTrustMeshController {

    private final ZeroTrustMeshFilter zeroTrustMeshFilter;

    public ZeroTrustMeshController(ZeroTrustMeshFilter zeroTrustMeshFilter) {
        this.zeroTrustMeshFilter = zeroTrustMeshFilter;
    }

    @GetMapping("/mtls-status")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<Map<String, Object>> mtlsStatus() {
        return ResponseEntity.ok(zeroTrustMeshFilter.getMeshStatus());
    }

    @PostMapping("/verify-xfcc")
    @PreAuthorize("hasAnyRole('SECURITY_ADMIN', 'SECURITY_ANALYST')")
    public ResponseEntity<ZeroTrustMeshFilter.MeshAttestationResult> verifyXfcc(@RequestBody Map<String, String> payload) {
        String xfcc = payload != null ? payload.getOrDefault("xfcc", "") : "";
        return ResponseEntity.ok(zeroTrustMeshFilter.verifySpiffeHeader(xfcc));
    }
}
