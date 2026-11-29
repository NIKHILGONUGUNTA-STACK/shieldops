package com.aegis.gateway.graph;

import com.aegis.gateway.graph.dto.QuarantineClusterRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class GraphControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    @MockitoBean
    private StringRedisTemplate redisTemplate;

    @Test
    void unauthenticatedRequestToTopologyReturns401() throws Exception {
        mockMvc.perform(get("/api/v1/security/graph/topology"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void customerRoleAccessToTopologyReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/security/graph/topology")
                .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_CUSTOMER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void analystCanRetrieveTopology() throws Exception {
        mockMvc.perform(get("/api/v1/security/graph/topology")
                .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_SECURITY_ANALYST"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalNodes", greaterThan(0)))
                .andExpect(jsonPath("$.totalEdges", greaterThan(0)))
                .andExpect(jsonPath("$.clusters", not(empty())));
    }

    @Test
    void analystCanRetrieveSyndicates() throws Exception {
        mockMvc.perform(get("/api/v1/security/graph/syndicates")
                .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_SECURITY_ANALYST"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", not(empty())))
                .andExpect(jsonPath("$[0].primaryThreatVector", notNullValue()))
                .andExpect(jsonPath("$[0].riskScore", greaterThan(0.0)));
    }

    @Test
    void analystCanRetrieveBlastRadius() throws Exception {
        mockMvc.perform(get("/api/v1/security/graph/blast-radius/sub:sub-attacker-alpha")
                .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_SECURITY_ANALYST"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.seedNodeId").value("sub:sub-attacker-alpha"))
                .andExpect(jsonPath("$.totalReachableNodes", greaterThan(0)))
                .andExpect(jsonPath("$.maxHopDepth", greaterThan(0)));
    }

    @Test
    void adminCanQuarantineSyndicate() throws Exception {
        QuarantineClusterRequest request = new QuarantineClusterRequest(
                "Immediate containment of money mule cluster",
                true,
                true
        );

        mockMvc.perform(post("/api/v1/security/graph/syndicates/SYND-RING-001/quarantine")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request))
                .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_SECURITY_ADMIN"))))
                .andExpect(status().isNoContent());
    }
}
