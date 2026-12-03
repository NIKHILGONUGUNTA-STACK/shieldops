package com.aegis.gateway.ratelimit;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AtomicRateLimitTest {

    @Test
    void concurrentRequestsEnforceExactQuotaInLocalFallback() throws Exception {
        AtomicRateLimitService service = new AtomicRateLimitService(null);
        service.upsertPolicy(new RateLimitPolicy("DEFAULT", 5, 60, true));

        int totalThreads = 20;
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch startGate = new CountDownLatch(1);
        CountDownLatch doneGate = new CountDownLatch(totalThreads);
        AtomicInteger allowedCount = new AtomicInteger(0);
        AtomicInteger shedCount = new AtomicInteger(0);

        for (int i = 0; i < totalThreads; i++) {
            pool.submit(() -> {
                try {
                    startGate.await();
                    RateLimitDecision d = service.evaluate("203.0.113.5", null, null, "/api/v1/customers");
                    if (d.allowed()) {
                        allowedCount.incrementAndGet();
                    } else {
                        shedCount.incrementAndGet();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    doneGate.countDown();
                }
            });
        }

        startGate.countDown();
        doneGate.await();
        pool.shutdown();

        assertEquals(5, allowedCount.get());
        assertEquals(15, shedCount.get());
        assertEquals(20L, service.getMetrics().get("fallbackActivations"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void redisLuaScriptExecutesAndFallsBackGracefullyOnFailure() {
        StringRedisTemplate redisTemplate = mock(StringRedisTemplate.class);
        when(redisTemplate.execute(any(RedisScript.class), anyList(), any()))
            .thenReturn(List.of(1L, 58L))
            .thenThrow(new RuntimeException("Redis connection refused"));

        AtomicRateLimitService service = new AtomicRateLimitService(redisTemplate);

        RateLimitDecision first = service.evaluate("198.51.100.7", null, "tenant-a", "/api/v1/orders");
        assertTrue(first.allowed());
        assertEquals("REDIS_LUA", first.mode());
        assertEquals(119L, first.remaining());

        RateLimitDecision second = service.evaluate("198.51.100.7", null, "tenant-a", "/api/v1/orders");
        assertTrue(second.allowed());
        assertEquals("LOCAL_FALLBACK", second.mode());
        assertEquals(1L, service.getMetrics().get("fallbackActivations"));
    }

    @Test
    void edgeFilterReturns429WithRateLimitAndRetryAfterHeaders() throws Exception {
        AtomicRateLimitService service = new AtomicRateLimitService(null);
        service.upsertPolicy(new RateLimitPolicy("AUTH", 2, 45, true));
        EdgeRateLimitFilter filter = new EdgeRateLimitFilter(service, true);

        for (int i = 0; i < 2; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/auth/login");
            req.setRemoteAddr("192.0.2.99");
            MockHttpServletResponse res = new MockHttpServletResponse();
            filter.doFilter(req, res, (r, s) -> ((MockHttpServletResponse) s).setStatus(200));
            assertEquals(200, res.getStatus());
            assertEquals("2", res.getHeader("X-RateLimit-Limit"));
            assertNotNull(res.getHeader("X-RateLimit-Reset"));
        }

        MockHttpServletRequest blockedReq = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        blockedReq.setRemoteAddr("192.0.2.99");
        MockHttpServletResponse blockedRes = new MockHttpServletResponse();
        filter.doFilter(blockedReq, blockedRes, (r, s) -> fail("Should not pass through when quota exhausted"));

        assertEquals(429, blockedRes.getStatus());
        assertEquals("0", blockedRes.getHeader("X-RateLimit-Remaining"));
        assertNotNull(blockedRes.getHeader("Retry-After"));
        assertTrue(blockedRes.getContentAsString().contains("Too Many Requests"));
    }

    @Test
    void controllerExposesMetricsAndPolicyUpsert() throws Exception {
        AtomicRateLimitService service = new AtomicRateLimitService(null);
        RateLimitController controller = new RateLimitController(service);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
        ObjectMapper mapper = new ObjectMapper();

        mockMvc.perform(post("/api/v1/security/ratelimit/policies")
                        .contentType("application/json")
                        .content(mapper.writeValueAsString(new RateLimitPolicy("PUBLIC", 30, 30, true))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tier").value("PUBLIC"))
                .andExpect(jsonPath("$.requestsPerWindow").value(30));

        mockMvc.perform(post("/api/v1/security/ratelimit/probe")
                        .contentType("application/json")
                        .content(mapper.writeValueAsString(Map.of("clientIp", "198.51.100.4", "path", "/api/v1/public/status"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(true))
                .andExpect(jsonPath("$.tier").value("PUBLIC"));

        mockMvc.perform(get("/api/v1/security/ratelimit/metrics"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalEvaluated").value(1))
                .andExpect(jsonPath("$.policies").isArray());
    }
}
