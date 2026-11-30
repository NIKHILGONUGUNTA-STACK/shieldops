package com.aegis.gateway.protocol;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Binary gRPC / HTTP2 Protobuf wire-frame inspector.
 * Parses /package.Service/Method paths and decodes 5-byte gRPC length-prefixed
 * frames and Protobuf field tags without requiring compiled .proto descriptors.
 */
@Service
public class GrpcInspectorService {

    private final int maxFrameBytes;
    private final int maxWireTags;

    private final AtomicLong totalInspected = new AtomicLong(0);
    private final AtomicLong frameAnomalies = new AtomicLong(0);
    private final Deque<Map<String, Object>> recentFindings = new ConcurrentLinkedDeque<>();

    public GrpcInspectorService(
            @Value("${aegis.protocol.grpc.max-frame-bytes:1048576}") int maxFrameBytes,
            @Value("${aegis.protocol.grpc.max-wire-tags:120}") int maxWireTags) {
        this.maxFrameBytes = maxFrameBytes;
        this.maxWireTags = maxWireTags;
    }

    public GrpcMetadataResult inspect(String requestPath, String contentType, byte[] rawFrame) {
        totalInspected.incrementAndGet();
        List<String> violations = new ArrayList<>();
        String serviceName = "unknown";
        String methodName = "unknown";

        if (requestPath != null && !requestPath.isBlank()) {
            String trimmed = requestPath.startsWith("/") ? requestPath.substring(1) : requestPath;
            String[] parts = trimmed.split("/");
            if (parts.length == 2 && !parts[0].isBlank() && !parts[1].isBlank()) {
                serviceName = parts[0];
                methodName = parts[1];
            } else {
                violations.add("GRPC_MALFORMED_PATH");
            }
        } else {
            violations.add("GRPC_MALFORMED_PATH");
        }

        boolean compressed = false;
        int declaredLength = 0;
        int actualPayloadBytes = 0;
        List<String> wireTags = new ArrayList<>();

        if (rawFrame != null && rawFrame.length > 0) {
            if (rawFrame.length < 5) {
                violations.add("GRPC_TRUNCATED_FRAME");
            } else {
                int flag = rawFrame[0] & 0xFF;
                if (flag > 1) {
                    violations.add("GRPC_INVALID_COMPRESSION_FLAG");
                }
                compressed = (flag == 1);
                declaredLength = ByteBuffer.wrap(rawFrame, 1, 4).getInt();
                actualPayloadBytes = rawFrame.length - 5;

                if (declaredLength < 0 || declaredLength > maxFrameBytes) {
                    violations.add("GRPC_OVERSIZED_FRAME");
                } else if (actualPayloadBytes < declaredLength) {
                    violations.add("GRPC_TRUNCATED_FRAME");
                }

                if (!compressed && actualPayloadBytes > 0) {
                    decodeProtobufTags(rawFrame, 5, Math.min(rawFrame.length, 5 + declaredLength), wireTags, violations);
                }
            }
        }

        if (wireTags.size() > maxWireTags) {
            violations.add("GRPC_HIGH_FIELD_COUNT");
        }

        double riskScore = violations.isEmpty() ? 0.0 : Math.min(1.0, 0.35 * violations.size());
        if (!violations.isEmpty()) {
            frameAnomalies.incrementAndGet();
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("protocol", "GRPC");
            entry.put("target", serviceName + "/" + methodName);
            entry.put("violations", List.copyOf(violations));
            entry.put("riskScore", riskScore);
            entry.put("timestamp", java.time.Instant.now().toString());
            recentFindings.addFirst(entry);
            while (recentFindings.size() > 100) {
                recentFindings.pollLast();
            }
        }

        return new GrpcMetadataResult(
            serviceName,
            methodName,
            contentType != null ? contentType : "application/grpc",
            compressed,
            declaredLength,
            actualPayloadBytes,
            List.copyOf(wireTags),
            riskScore,
            List.copyOf(violations)
        );
    }

    private void decodeProtobufTags(byte[] buf, int start, int end, List<String> outTags, List<String> violations) {
        int pos = start;
        while (pos < end && outTags.size() <= maxWireTags + 5) {
            long[] tagRes = readVarint(buf, pos, end);
            if (tagRes == null) {
                violations.add("GRPC_MALFORMED_PROTOBUF_VARINT");
                return;
            }
            long tag = tagRes[0];
            pos = (int) tagRes[1];

            int fieldNum = (int) (tag >>> 3);
            int wireType = (int) (tag & 0x7);
            if (fieldNum <= 0) {
                violations.add("GRPC_INVALID_FIELD_NUMBER");
                return;
            }

            String wireName = switch (wireType) {
                case 0 -> "varint";
                case 1 -> "fixed64";
                case 2 -> "bytes";
                case 5 -> "fixed32";
                default -> "invalid";
            };
            if ("invalid".equals(wireName)) {
                violations.add("GRPC_INVALID_WIRE_TYPE");
                return;
            }
            outTags.add("f" + fieldNum + ":" + wireName);

            switch (wireType) {
                case 0 -> {
                    long[] val = readVarint(buf, pos, end);
                    if (val == null) {
                        violations.add("GRPC_TRUNCATED_PROTOBUF_FIELD");
                        return;
                    }
                    pos = (int) val[1];
                }
                case 1 -> {
                    if (pos + 8 > end) {
                        violations.add("GRPC_TRUNCATED_PROTOBUF_FIELD");
                        return;
                    }
                    pos += 8;
                }
                case 2 -> {
                    long[] lenRes = readVarint(buf, pos, end);
                    if (lenRes == null || lenRes[0] < 0 || pos + (int) (lenRes[1] - pos) + lenRes[0] > end) {
                        violations.add("GRPC_TRUNCATED_PROTOBUF_FIELD");
                        return;
                    }
                    pos = (int) lenRes[1] + (int) lenRes[0];
                }
                case 5 -> {
                    if (pos + 4 > end) {
                        violations.add("GRPC_TRUNCATED_PROTOBUF_FIELD");
                        return;
                    }
                    pos += 4;
                }
                default -> {
                    return;
                }
            }
        }
    }

    private long[] readVarint(byte[] buf, int pos, int end) {
        long result = 0;
        int shift = 0;
        while (pos < end && shift < 64) {
            int b = buf[pos++] & 0xFF;
            result |= (long) (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return new long[]{result, pos};
            }
            shift += 7;
        }
        return null;
    }

    public Map<String, Object> getSummaryMetrics() {
        Map<String, Object> metrics = new LinkedHashMap<>();
        metrics.put("totalGrpcInspected", totalInspected.get());
        metrics.put("grpcFrameAnomalies", frameAnomalies.get());
        metrics.put("recentGrpcFindings", List.copyOf(recentFindings));
        return metrics;
    }
}
