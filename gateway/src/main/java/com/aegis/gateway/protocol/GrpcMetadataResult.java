package com.aegis.gateway.protocol;

import java.util.List;

/**
 * Result of gRPC / HTTP2 Protobuf wire-frame inspection.
 */
public record GrpcMetadataResult(
    String serviceName,
    String methodName,
    String contentType,
    boolean compressed,
    int declaredFrameLengthBytes,
    int actualPayloadBytes,
    List<String> decodedWireTags,
    double riskScore,
    List<String> violations
) {}
