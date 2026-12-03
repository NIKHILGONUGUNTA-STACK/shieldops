package com.aegis.gateway.validation;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class InlineValidationAndSsrfTest {

    private SsrfGuardService ssrfGuardService;
    private InlineSchemaValidationService validationService;
    private InlineSchemaValidationFilter filter;
    private ValidationController controller;
    private ObjectMapper objectMapper;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        ssrfGuardService = new SsrfGuardService();
        validationService = new InlineSchemaValidationService(ssrfGuardService, 1_048_576);
        filter = new InlineSchemaValidationFilter(validationService, true);
        controller = new ValidationController(validationService, ssrfGuardService);
        mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
    }

    @Test
    void ssrfGuardAllowsPublicHttpsUrl() {
        ValidationDecision decision = ssrfGuardService.validateUrl("https://api.example.com/webhooks/events");
        assertTrue(decision.allowed());
        assertEquals("NONE", decision.violationCode());
        assertTrue(decision.blockedUrls().isEmpty());
    }

    @Test
    void ssrfGuardBlocksCloudMetadataAndInternalAddresses() {
        ValidationDecision awsMeta = ssrfGuardService.validateUrl("http://169.254.169.254/latest/meta-data/");
        assertFalse(awsMeta.allowed());
        assertFalse(awsMeta.blockedUrls().isEmpty());

        ValidationDecision loopback = ssrfGuardService.validateUrl("http://127.0.0.1:8080/internal");
        assertFalse(loopback.allowed());

        ValidationDecision rfc1918 = ssrfGuardService.validateUrl("https://10.0.0.1/admin");
        assertFalse(rfc1918.allowed());

        ValidationDecision fileScheme = ssrfGuardService.validateUrl("file:///etc/passwd");
        assertFalse(fileScheme.allowed());

        ValidationDecision userInfo = ssrfGuardService.validateUrl("https://user@api.example.com/hook");
        assertFalse(userInfo.allowed());
    }

    @Test
    void inlineSchemaBlocksMassAssignmentOnPublicRoutes() {
        String body = "{\"name\":\"Alice\",\"role\":\"ADMIN\",\"isAdmin\":true}";
        ValidationDecision decision = validationService.validateJsonPayload("/api/v1/customers", body);
        assertFalse(decision.allowed());
        assertTrue(decision.blockedFields().contains("role"));
        assertTrue(decision.blockedFields().contains("isAdmin"));
    }

    @Test
    void inlineSchemaAllowsPrivilegedFieldsOnSecurityAdminRoutes() {
        String body = "{\"username\":\"secops\",\"role\":\"SECURITY_ADMIN\"}";
        ValidationDecision decision = validationService.validateJsonPayload("/api/v1/security/admin/users", body);
        assertTrue(decision.allowed());
    }

    @Test
    void inlineSchemaBlocksEmbeddedSsrfUrlAndOversizedPayload() {
        String ssrfBody = "{\"callbackUrl\":\"http://169.254.169.254/latest/meta-data/\"}";
        ValidationDecision ssrfDecision = validationService.validateJsonPayload("/api/v1/webhooks", ssrfBody);
        assertFalse(ssrfDecision.allowed());
        assertFalse(ssrfDecision.blockedUrls().isEmpty());

        StringBuilder huge = new StringBuilder("{\"data\":\"");
        for (int i = 0; i < 1_048_600; i++) {
            huge.append('a');
        }
        huge.append("\"}");
        ValidationDecision sizeDecision = validationService.validateJsonPayload("/api/v1/webhooks", huge.toString());
        assertFalse(sizeDecision.allowed());
    }

    @Test
    void filterBlocksInvalidPayloadAndReplaysValidPayload() throws Exception {
        MockHttpServletRequest blockedReq = new MockHttpServletRequest("POST", "/api/v1/customers");
        blockedReq.setContentType("application/json");
        blockedReq.setContent("{\"name\":\"Bob\",\"isAdmin\":true}".getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse blockedResp = new MockHttpServletResponse();

        filter.doFilter(blockedReq, blockedResp, (req, res) -> fail("Chain should not be invoked for blocked payload"));
        assertEquals(400, blockedResp.getStatus());
        assertTrue(blockedResp.getContentAsString().contains("isAdmin"));

        MockHttpServletRequest allowedReq = new MockHttpServletRequest("POST", "/api/v1/customers");
        allowedReq.setContentType("application/json");
        String validJson = "{\"name\":\"Bob\",\"email\":\"bob@example.com\"}";
        allowedReq.setContent(validJson.getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse allowedResp = new MockHttpServletResponse();
        AtomicReference<String> downstreamBody = new AtomicReference<>();

        FilterChain chain = (req, res) -> {
            byte[] bytes = req.getInputStream().readAllBytes();
            downstreamBody.set(new String(bytes, StandardCharsets.UTF_8));
            ((MockHttpServletResponse) res).setStatus(200);
        };
        filter.doFilter(allowedReq, allowedResp, chain);
        assertEquals(200, allowedResp.getStatus());
        assertEquals(validJson, downstreamBody.get());
    }

    @Test
    void controllerExposesSummaryAndValidationEndpoints() throws Exception {
        mockMvc.perform(post("/api/v1/security/validation/test-url")
                        .contentType("application/json")
                        .content(objectMapper.writeValueAsString(Map.of("url", "http://169.254.169.254/latest"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false));

        mockMvc.perform(post("/api/v1/security/validation/test-payload")
                        .contentType("application/json")
                        .content(objectMapper.writeValueAsString(Map.of(
                                "path", "/api/v1/customers",
                                "body", "{\"role\":\"ADMIN\"}"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false));

        mockMvc.perform(get("/api/v1/security/validation/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalUrlsChecked").isNumber())
                .andExpect(jsonPath("$.ssrfBlockedCount").isNumber())
                .andExpect(jsonPath("$.totalPayloadsValidated").isNumber())
                .andExpect(jsonPath("$.massAssignmentBlocked").isNumber());
    }
}
