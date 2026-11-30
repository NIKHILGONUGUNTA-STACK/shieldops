package com.aegis.gateway.protocol;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lexical/AST GraphQL query inspector detecting deep nested recursion,
 * batched alias IDOR amplification, and introspection abuse.
 */
@Service
public class GraphQlInspectorService {

    private static final Pattern OPERATION_PATTERN = Pattern.compile(
        "^\\s*(query|mutation|subscription)\\s*([A-Za-z_][A-Za-z0-9_]*)?", Pattern.CASE_INSENSITIVE
    );
    private static final Pattern INTROSPECTION_PATTERN = Pattern.compile("\\b(__schema|__type)\\b");
    private static final Pattern ID_ARG_PATTERN = Pattern.compile(
        "\\b(?:id|customerId|accountId|userId|resourceId)\\s*:\\s*\"?([A-Za-z0-9_-]{1,64})\"?"
    );

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final int maxAllowedDepth;
    private final int maxAllowedAliases;
    private final int maxComplexityScore;

    private final AtomicLong totalInspected = new AtomicLong(0);
    private final AtomicLong depthViolations = new AtomicLong(0);
    private final AtomicLong aliasViolations = new AtomicLong(0);
    private final AtomicLong introspectionAlerts = new AtomicLong(0);
    private final Deque<Map<String, Object>> recentFindings = new ConcurrentLinkedDeque<>();

    public GraphQlInspectorService(
            @Value("${aegis.protocol.graphql.max-depth:6}") int maxAllowedDepth,
            @Value("${aegis.protocol.graphql.max-aliases:10}") int maxAllowedAliases,
            @Value("${aegis.protocol.graphql.max-complexity:100}") int maxComplexityScore) {
        this.maxAllowedDepth = maxAllowedDepth;
        this.maxAllowedAliases = maxAllowedAliases;
        this.maxComplexityScore = maxComplexityScore;
    }

    public GraphQlAstResult inspectJsonPayload(String jsonBody) {
        if (jsonBody == null || jsonBody.isBlank()) {
            return inspect("");
        }
        try {
            JsonNode node = objectMapper.readTree(jsonBody);
            if (node.has("query") && node.get("query").isTextual()) {
                return inspect(node.get("query").asText());
            }
            // Handle batched GraphQL array [{ "query": ... }, ...]
            if (node.isArray() && !node.isEmpty()) {
                int batchSize = node.size();
                int worstDepth = 0;
                int totalAliases = 0;
                int totalFields = 0;
                boolean anyIntrospection = false;
                List<String> allIds = new ArrayList<>();
                Set<String> allViolations = new LinkedHashSet<>();

                for (JsonNode item : node) {
                    if (item.has("query") && item.get("query").isTextual()) {
                        GraphQlAstResult sub = inspect(item.get("query").asText());
                        worstDepth = Math.max(worstDepth, sub.maxDepth());
                        totalAliases += sub.aliasCount();
                        totalFields += sub.fieldCount();
                        anyIntrospection = anyIntrospection || sub.introspectionDetected();
                        allIds.addAll(sub.extractedIds());
                        allViolations.addAll(sub.violations());
                    }
                }
                if (batchSize > maxAllowedAliases) {
                    allViolations.add("GRAPHQL_BATCH_AMPLIFICATION");
                    aliasViolations.incrementAndGet();
                }
                int complexity = totalFields + (worstDepth * 5) + ((totalAliases + batchSize) * 8);
                double risk = computeRiskScore(allViolations, worstDepth, totalAliases + batchSize, complexity);
                return new GraphQlAstResult(
                    "BATCH_QUERY", "batch_" + batchSize, worstDepth, totalAliases + batchSize,
                    totalFields, anyIntrospection, complexity, risk, allIds, List.copyOf(allViolations)
                );
            }
        } catch (Exception ignored) {
            // Fallback to inspecting raw string as GraphQL query text
        }
        return inspect(jsonBody);
    }

    public GraphQlAstResult inspect(String rawQuery) {
        totalInspected.incrementAndGet();
        if (rawQuery == null || rawQuery.isBlank()) {
            return new GraphQlAstResult("UNKNOWN", "", 0, 0, 0, false, 0, 0.0, List.of(), List.of());
        }

        String sanitized = stripStringsAndComments(rawQuery);
        String opType = "QUERY";
        String opName = "anonymous";
        Matcher opMatcher = OPERATION_PATTERN.matcher(sanitized);
        if (opMatcher.find()) {
            opType = opMatcher.group(1).toUpperCase(Locale.ROOT);
            if (opMatcher.group(2) != null && !opMatcher.group(2).isBlank()) {
                opName = opMatcher.group(2);
            }
        }

        int currentDepth = 0;
        int maxDepth = 0;
        int parenDepth = 0;
        int aliasCount = 0;
        int fieldCount = 0;

        StringBuilder token = new StringBuilder();
        boolean prevTokenWasIdentifier = false;

        for (int i = 0; i < sanitized.length(); i++) {
            char c = sanitized.charAt(i);
            if (c == '(') {
                if (!token.isEmpty()) {
                    fieldCount++;
                    token.setLength(0);
                }
                parenDepth++;
                prevTokenWasIdentifier = false;
            } else if (c == ')') {
                parenDepth = Math.max(0, parenDepth - 1);
                token.setLength(0);
                prevTokenWasIdentifier = false;
            } else if (c == '{') {
                if (!token.isEmpty()) {
                    fieldCount++;
                    token.setLength(0);
                }
                currentDepth++;
                maxDepth = Math.max(maxDepth, currentDepth);
                prevTokenWasIdentifier = false;
            } else if (c == '}') {
                if (!token.isEmpty()) {
                    fieldCount++;
                    token.setLength(0);
                }
                currentDepth = Math.max(0, currentDepth - 1);
                prevTokenWasIdentifier = false;
            } else if (c == ':' && parenDepth == 0 && prevTokenWasIdentifier) {
                aliasCount++;
                token.setLength(0);
                prevTokenWasIdentifier = false;
            } else if (Character.isLetterOrDigit(c) || c == '_') {
                token.append(c);
                prevTokenWasIdentifier = true;
            } else {
                if (!token.isEmpty()) {
                    String word = token.toString();
                    if (parenDepth == 0 && !isKeyword(word)) {
                        fieldCount++;
                    }
                    token.setLength(0);
                }
                if (!Character.isWhitespace(c)) {
                    prevTokenWasIdentifier = false;
                }
            }
        }

        boolean introspection = INTROSPECTION_PATTERN.matcher(sanitized).find();

        List<String> extractedIds = new ArrayList<>();
        Matcher idMatcher = ID_ARG_PATTERN.matcher(rawQuery);
        while (idMatcher.find() && extractedIds.size() < 50) {
            extractedIds.add(idMatcher.group(1));
        }

        int complexityScore = fieldCount + (maxDepth * 5) + (aliasCount * 8);
        List<String> violations = new ArrayList<>();
        if (maxDepth > maxAllowedDepth) {
            violations.add("GRAPHQL_DEPTH_EXCEEDED");
            depthViolations.incrementAndGet();
        }
        if (aliasCount > maxAllowedAliases) {
            violations.add("GRAPHQL_ALIAS_BATCH_IDOR");
            aliasViolations.incrementAndGet();
        }
        if (introspection) {
            violations.add("GRAPHQL_INTROSPECTION_ABUSE");
            introspectionAlerts.incrementAndGet();
        }
        if (complexityScore > maxComplexityScore) {
            violations.add("GRAPHQL_COMPLEXITY_EXCEEDED");
        }

        double riskScore = computeRiskScore(violations, maxDepth, aliasCount, complexityScore);
        GraphQlAstResult result = new GraphQlAstResult(
            opType, opName, maxDepth, aliasCount, fieldCount, introspection,
            complexityScore, riskScore, List.copyOf(extractedIds), List.copyOf(violations)
        );

        if (!violations.isEmpty()) {
            recordFinding("GRAPHQL", opType + " " + opName, violations, riskScore);
        }
        return result;
    }

    private double computeRiskScore(Collection<String> violations, int depth, int aliases, int complexity) {
        if (violations.isEmpty()) {
            return 0.0;
        }
        double score = 0.25 * violations.size();
        if (depth > maxAllowedDepth) {
            score += Math.min(0.3, (depth - maxAllowedDepth) * 0.05);
        }
        if (aliases > maxAllowedAliases) {
            score += Math.min(0.3, (aliases - maxAllowedAliases) * 0.03);
        }
        if (complexity > maxComplexityScore) {
            score += 0.15;
        }
        return Math.min(1.0, Math.round(score * 1000.0) / 1000.0);
    }

    private String stripStringsAndComments(String input) {
        StringBuilder sb = new StringBuilder(input.length());
        boolean inString = false;
        boolean inComment = false;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (inComment) {
                if (c == '\n') {
                    inComment = false;
                    sb.append('\n');
                }
                continue;
            }
            if (inString) {
                if (c == '\\' && i + 1 < input.length()) {
                    i++;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (c == '#') {
                inComment = true;
            } else if (c == '"') {
                inString = true;
                sb.append(' ');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private boolean isKeyword(String word) {
        return switch (word.toLowerCase(Locale.ROOT)) {
            case "query", "mutation", "subscription", "fragment", "on", "true", "false", "null" -> true;
            default -> false;
        };
    }

    private void recordFinding(String protocol, String target, List<String> violations, double riskScore) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("protocol", protocol);
        entry.put("target", target);
        entry.put("violations", violations);
        entry.put("riskScore", riskScore);
        entry.put("timestamp", java.time.Instant.now().toString());
        recentFindings.addFirst(entry);
        while (recentFindings.size() > 100) {
            recentFindings.pollLast();
        }
    }

    public Map<String, Object> getSummaryMetrics() {
        Map<String, Object> metrics = new LinkedHashMap<>();
        metrics.put("totalGraphQlInspected", totalInspected.get());
        metrics.put("depthViolations", depthViolations.get());
        metrics.put("aliasBatchViolations", aliasViolations.get());
        metrics.put("introspectionAlerts", introspectionAlerts.get());
        metrics.put("recentGraphQlFindings", List.copyOf(recentFindings));
        return metrics;
    }
}
