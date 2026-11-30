package com.aegis.gateway.protocol;

import java.util.List;

/**
 * Result of static/lexical GraphQL AST inspection.
 */
public record GraphQlAstResult(
    String operationType,
    String operationName,
    int maxDepth,
    int aliasCount,
    int fieldCount,
    boolean introspectionDetected,
    int complexityScore,
    double riskScore,
    List<String> extractedIds,
    List<String> violations
) {}
