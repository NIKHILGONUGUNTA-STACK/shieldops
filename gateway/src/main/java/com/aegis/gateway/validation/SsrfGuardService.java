package com.aegis.gateway.validation;

import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.net.URI;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Guards against Server-Side Request Forgery (OWASP API7:2023) by validating
 * URLs/callbacks against allowed HTTP(S) schemes and blocking loopback,
 * RFC-1918 private networks, link-local, and cloud metadata endpoints.
 */
@Service
public class SsrfGuardService {

    private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");
    private static final Set<String> METADATA_HOSTS = Set.of(
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
        "localhost"
    );

    private final AtomicLong totalChecked = new AtomicLong(0);
    private final AtomicLong blockedCount = new AtomicLong(0);
    private final Deque<Map<String, Object>> recentBlocked = new ConcurrentLinkedDeque<>();

    public ValidationDecision validateUrl(String rawUrl) {
        totalChecked.incrementAndGet();
        if (rawUrl == null || rawUrl.isBlank()) {
            return recordBlock("ERR_SSRF_EMPTY_URL", "Empty or blank URL is not permitted.", rawUrl);
        }

        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            return recordBlock("ERR_SSRF_MALFORMED_URI", "Malformed URI syntax.", rawUrl);
        }

        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "";
        if (!ALLOWED_SCHEMES.contains(scheme)) {
            return recordBlock("ERR_SSRF_DISALLOWED_SCHEME", "Disallowed URI scheme: " + scheme, rawUrl);
        }

        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isBlank()) {
            return recordBlock("ERR_SSRF_USERINFO_SMUGGLING", "URI userinfo credentials are not permitted.", rawUrl);
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return recordBlock("ERR_SSRF_MISSING_HOST", "URI missing target host.", rawUrl);
        }

        String lowerHost = host.toLowerCase(Locale.ROOT);
        if (METADATA_HOSTS.contains(lowerHost) || lowerHost.endsWith(".internal") || lowerHost.endsWith(".local")) {
            return recordBlock("ERR_SSRF_INTERNAL_METADATA", "Blocked internal or cloud metadata host: " + host, rawUrl);
        }

        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            for (InetAddress addr : addresses) {
                if (isForbiddenAddress(addr)) {
                    return recordBlock(
                        "ERR_SSRF_PRIVATE_NETWORK",
                        "Host resolves to restricted internal IP range: " + addr.getHostAddress(),
                        rawUrl
                    );
                }
            }
        } catch (Exception e) {
            // If DNS fails in offline/sandboxed environment, check literal IP patterns cleanly
            if (isLiteralPrivateOrLoopback(lowerHost)) {
                return recordBlock("ERR_SSRF_PRIVATE_NETWORK", "Restricted literal IP host: " + host, rawUrl);
            }
        }

        return ValidationDecision.allow();
    }

    private boolean isForbiddenAddress(InetAddress addr) {
        return addr.isAnyLocalAddress()
            || addr.isLoopbackAddress()
            || addr.isLinkLocalAddress()
            || addr.isSiteLocalAddress()
            || addr.isMulticastAddress()
            || isCarrierGradeNat(addr);
    }

    private boolean isCarrierGradeNat(InetAddress addr) {
        byte[] b = addr.getAddress();
        if (b.length == 4) {
            int first = b[0] & 0xFF;
            int second = b[1] & 0xFF;
            // 100.64.0.0/10 (RFC 6598) & 169.254.0.0/16
            if (first == 100 && second >= 64 && second <= 127) {
                return true;
            }
            if (first == 169 && second == 254) {
                return true;
            }
            if (first == 0) {
                return true;
            }
        }
        return false;
    }

    private boolean isLiteralPrivateOrLoopback(String host) {
        return host.startsWith("127.")
            || host.startsWith("10.")
            || host.startsWith("192.168.")
            || host.startsWith("169.254.")
            || host.equals("::1")
            || host.equals("[::1]")
            || host.startsWith("fc")
            || host.startsWith("fd");
    }

    private ValidationDecision recordBlock(String code, String reason, String url) {
        blockedCount.incrementAndGet();
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("code", code);
        item.put("url", url != null ? url : "");
        item.put("reason", reason);
        item.put("timestamp", java.time.Instant.now().toString());
        recentBlocked.addFirst(item);
        while (recentBlocked.size() > 50) {
            recentBlocked.pollLast();
        }
        return ValidationDecision.block(code, reason, List.of(), List.of(url != null ? url : ""));
    }

    public Map<String, Object> getSummary() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("totalUrlsChecked", totalChecked.get());
        out.put("ssrfBlockedCount", blockedCount.get());
        out.put("recentSsrfBlocked", List.copyOf(recentBlocked));
        return out;
    }
}
