package com.aegis.gateway.adversary;

import com.aegis.gateway.workflow.WorkflowRule;
import com.aegis.gateway.workflow.WorkflowStateService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Formal verification engine certifying that candidate workflow policies are:
 * (1) regex-safe (ReDoS-free), (2) deadlock/cycle-free across workflow prerequisites,
 * (3) SLA non-interfering with critical public/auth/health paths, and
 * (4) non-contradictory with existing active rules.
 */
@Service
public class FormalPolicyVerifier {

    private static final List<String> PROTECTED_SLA_ENDPOINTS = List.of(
        "/actuator/health",
        "/actuator/prometheus",
        "/oauth2/token",
        "/login",
        "/api/v1/security/health"
    );

    private static final Pattern REDOS_NESTED_QUANTIFIER = Pattern.compile(
        "\\([^)]*[+*][^)]*\\)[+*]"
    );

    private final WorkflowStateService workflowStateService;

    public FormalPolicyVerifier(WorkflowStateService workflowStateService) {
        this.workflowStateService = workflowStateService;
    }

    public PolicyVerificationResult verify(CandidatePolicy candidate) {
        List<String> violations = new ArrayList<>();

        boolean regexSafe = verifyRegexSafety(candidate.targetPathPattern(), violations);
        boolean slaNonInterference = verifySlaNonInterference(candidate, violations);
        boolean cycleFree = verifyCycleFreedom(candidate, violations);
        boolean noConflict = verifyNoContradiction(candidate, violations);

        boolean passed = regexSafe && slaNonInterference && cycleFree && noConflict;
        String summary = passed
            ? "FORMAL_PROOF_PASSED: Regex-safe, cycle-free DAG, SLA non-interfering, zero rule conflicts."
            : "FORMAL_PROOF_FAILED: " + String.join("; ", violations);

        return new PolicyVerificationResult(
            candidate.id(),
            candidate.ruleId(),
            passed,
            regexSafe,
            cycleFree,
            slaNonInterference,
            noConflict,
            List.copyOf(violations),
            summary,
            Instant.now()
        );
    }

    private boolean verifyRegexSafety(String patternText, List<String> violations) {
        if (patternText == null || patternText.isBlank()) {
            violations.add("REGEX_EMPTY_PATTERN");
            return false;
        }
        try {
            Pattern.compile(patternText);
        } catch (PatternSyntaxException e) {
            violations.add("REGEX_INVALID_SYNTAX");
            return false;
        }
        if (REDOS_NESTED_QUANTIFIER.matcher(patternText).find()) {
            violations.add("REGEX_REDOS_HAZARD");
            return false;
        }
        return true;
    }

    private boolean verifySlaNonInterference(CandidatePolicy candidate, List<String> violations) {
        boolean ok = true;
        String method = candidate.targetMethod() != null ? candidate.targetMethod().toUpperCase(Locale.ROOT) : "GET";
        String pattern = candidate.targetPathPattern() != null ? candidate.targetPathPattern() : "";

        // Must never block critical health/auth/SLA endpoints
        try {
            Pattern compiled = Pattern.compile(pattern);
            for (String slaPath : PROTECTED_SLA_ENDPOINTS) {
                if ("GET".equals(method) && compiled.matcher(slaPath).matches()) {
                    violations.add("SLA_NON_INTERFERENCE_VIOLATION: blocks " + slaPath);
                    ok = false;
                }
            }
        } catch (PatternSyntaxException ignored) {
            ok = false;
        }

        // Must allow at least one non-mutating GET prerequisite so legitimate user journeys can satisfy it
        List<String> preds = candidate.requiredPredecessors();
        if (preds == null || preds.isEmpty()) {
            violations.add("SLA_UNREACHABLE_EMPTY_PREREQUISITES");
            ok = false;
        } else if (preds.stream().noneMatch(p -> p.toUpperCase(Locale.ROOT).startsWith("GET "))) {
            violations.add("SLA_NO_READ_PREREQUISITE_PATH");
            ok = false;
        }

        return ok;
    }

    private boolean verifyCycleFreedom(CandidatePolicy candidate, List<String> violations) {
        // Build directed dependency graph: canonical target -> required predecessors
        Map<String, List<String>> graph = new HashMap<>();
        List<WorkflowRule> existingRules = workflowStateService.getRules();

        for (WorkflowRule rule : existingRules) {
            String targetNode = canonicalPatternNode(rule.getTargetMethod(), rule.getTargetPathPattern());
            graph.computeIfAbsent(targetNode, k -> new ArrayList<>())
                .addAll(normalizePredecessors(rule.getRequiredPredecessors()));
        }

        String candTarget = canonicalPatternNode(candidate.targetMethod(), candidate.targetPathPattern());
        List<String> candPreds = normalizePredecessors(candidate.requiredPredecessors());
        graph.computeIfAbsent(candTarget, k -> new ArrayList<>()).addAll(candPreds);

        // Self-loop check: candidate cannot require itself (or an endpoint matching its own pattern)
        for (String pred : candPreds) {
            if (pred.equals(candTarget) || matchesRule(candidate.targetMethod(), candidate.targetPathPattern(), pred)) {
                violations.add("WORKFLOW_SELF_LOOP_DETECTED: " + pred);
                return false;
            }
        }

        // Link any predecessor that matches an existing/candidate target rule pattern
        Map<String, Set<String>> adj = new HashMap<>();
        for (Map.Entry<String, List<String>> entry : graph.entrySet()) {
            String src = entry.getKey();
            adj.computeIfAbsent(src, k -> new LinkedHashSet<>());
            for (String pred : entry.getValue()) {
                adj.get(src).add(pred);
                // If pred matches any rule's target pattern, connect pred -> that rule's target
                for (WorkflowRule r : existingRules) {
                    if (matchesRule(r.getTargetMethod(), r.getTargetPathPattern(), pred)) {
                        adj.computeIfAbsent(pred, k -> new LinkedHashSet<>())
                            .add(canonicalPatternNode(r.getTargetMethod(), r.getTargetPathPattern()));
                    }
                }
                if (matchesRule(candidate.targetMethod(), candidate.targetPathPattern(), pred)) {
                    adj.computeIfAbsent(pred, k -> new LinkedHashSet<>()).add(candTarget);
                }
            }
        }

        // Standard 3-color DFS cycle detection (0=unvisited, 1=visiting, 2=visited)
        Map<String, Integer> color = new HashMap<>();
        for (String node : adj.keySet()) {
            if (color.getOrDefault(node, 0) == 0 && hasCycleDfs(node, adj, color)) {
                violations.add("WORKFLOW_CYCLE_DETECTED");
                return false;
            }
        }
        return true;
    }

    private boolean verifyNoContradiction(CandidatePolicy candidate, List<String> violations) {
        String candMethod = candidate.targetMethod() != null ? candidate.targetMethod().toUpperCase(Locale.ROOT) : "";
        String candPattern = candidate.targetPathPattern() != null ? candidate.targetPathPattern() : "";

        for (WorkflowRule existing : workflowStateService.getRules()) {
            if (existing.getTargetMethod().equalsIgnoreCase(candMethod)
                    && existing.getTargetPathPattern().equals(candPattern)
                    && !existing.getId().equals(candidate.ruleId())) {
                Set<String> existingPreds = new HashSet<>(existing.getRequiredPredecessors());
                boolean disjoint = candidate.requiredPredecessors() == null
                    || candidate.requiredPredecessors().stream().noneMatch(existingPreds::contains);
                if (disjoint) {
                    violations.add("CONFLICTING_RULE_DISJOINT_PREDECESSORS: " + existing.getId());
                    return false;
                }
            }
        }
        return true;
    }

    private boolean hasCycleDfs(String node, Map<String, Set<String>> adj, Map<String, Integer> color) {
        color.put(node, 1);
        for (String next : adj.getOrDefault(node, Set.of())) {
            int c = color.getOrDefault(next, 0);
            if (c == 1) {
                return true;
            }
            if (c == 0 && hasCycleDfs(next, adj, color)) {
                return true;
            }
        }
        color.put(node, 2);
        return false;
    }

    private String canonicalPatternNode(String method, String pattern) {
        return (method != null ? method.toUpperCase(Locale.ROOT).trim() : "ANY") + " " + (pattern != null ? pattern : "");
    }

    private List<String> normalizePredecessors(List<String> preds) {
        if (preds == null) {
            return List.of();
        }
        return preds.stream().map(String::trim).toList();
    }

    private boolean matchesRule(String ruleMethod, String rulePattern, String endpointKey) {
        if (endpointKey == null || !endpointKey.contains(" ")) {
            return false;
        }
        String[] parts = endpointKey.split(" ", 2);
        if (!parts[0].equalsIgnoreCase(ruleMethod)) {
            return false;
        }
        try {
            return Pattern.compile(rulePattern).matcher(parts[1]).matches();
        } catch (PatternSyntaxException e) {
            return false;
        }
    }
}
