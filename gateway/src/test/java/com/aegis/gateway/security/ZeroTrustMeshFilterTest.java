package com.aegis.gateway.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ZeroTrustMeshFilterTest {

    @Test
    void strictMeshAllowsValidSpiffeXfccAndRejectsSpoofedOrMissingCert() throws Exception {
        ZeroTrustMeshFilter filter = new ZeroTrustMeshFilter(
            true,
            "cluster.local",
            "spiffe://cluster.local/ns/aegis/sa/"
        );

        MockHttpServletRequest validReq = new MockHttpServletRequest("GET", "/api/v1/customers");
        validReq.addHeader(
            "X-Forwarded-Client-Cert",
            "By=spiffe://cluster.local/ns/aegis/sa/customer-service;Hash=abc123;URI=spiffe://cluster.local/ns/aegis/sa/aegis-gateway"
        );
        MockHttpServletResponse validRes = new MockHttpServletResponse();
        filter.doFilter(validReq, validRes, (req, res) -> ((MockHttpServletResponse) res).setStatus(200));
        assertEquals(200, validRes.getStatus());

        MockHttpServletRequest missingReq = new MockHttpServletRequest("GET", "/api/v1/customers");
        MockHttpServletResponse missingRes = new MockHttpServletResponse();
        filter.doFilter(missingReq, missingRes, (req, res) -> fail("Missing cert must be rejected in strict mode"));
        assertEquals(403, missingRes.getStatus());
        assertTrue(missingRes.getContentAsString().contains("ERR_MTLS_SPIFFE_REQUIRED"));

        MockHttpServletRequest spoofedReq = new MockHttpServletRequest("GET", "/api/v1/customers");
        spoofedReq.addHeader("X-Spiffe-Id", "spiffe://evil.cluster/ns/rogue/sa/attacker");
        MockHttpServletResponse spoofedRes = new MockHttpServletResponse();
        filter.doFilter(spoofedReq, spoofedRes, (req, res) -> fail("Spoofed SPIFFE ID must be rejected"));
        assertEquals(403, spoofedRes.getStatus());
        assertTrue(spoofedRes.getContentAsString().contains("ERR_MTLS_SPIFFE_UNTRUSTED"));
    }

    @Test
    void controllerReturnsMtlsStatusAndVerifiesXfcc() throws Exception {
        ZeroTrustMeshFilter filter = new ZeroTrustMeshFilter(
            true,
            "cluster.local",
            "spiffe://cluster.local/ns/aegis/sa/"
        );
        ZeroTrustMeshController controller = new ZeroTrustMeshController(filter);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
        ObjectMapper mapper = new ObjectMapper();

        mockMvc.perform(post("/api/v1/security/mesh/verify-xfcc")
                        .contentType("application/json")
                        .content(mapper.writeValueAsString(Map.of(
                            "xfcc", "By=spiffe://cluster.local/ns/aegis/sa/account-service;URI=spiffe://cluster.local/ns/aegis/sa/aegis-gateway"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(true))
                .andExpect(jsonPath("$.spiffeId").value("spiffe://cluster.local/ns/aegis/sa/aegis-gateway"));

        mockMvc.perform(get("/api/v1/security/mesh/mtls-status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.strictMtlsEnabled").value(true))
                .andExpect(jsonPath("$.trustDomain").value("cluster.local"))
                .andExpect(jsonPath("$.verifiedCount").value(1));
    }
}
