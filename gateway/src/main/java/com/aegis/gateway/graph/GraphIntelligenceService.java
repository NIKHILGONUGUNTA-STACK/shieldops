package com.aegis.gateway.graph;

import com.aegis.gateway.graph.dto.*;
import com.aegis.gateway.soar.DynamicWafService;
import com.aegis.gateway.soar.TokenRevocationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

@Service
public class GraphIntelligenceService {
    private static final Logger log = LoggerFactory.getLogger(GraphIntelligenceService.class);
    private static final double INR_PER_USD = 84.0;

    private final JdbcClient jdbcClient;
    private final DynamicWafService dynamicWafService;
    private final TokenRevocationService tokenRevocationService;

    private final Map<String, GraphNode> nodes = new ConcurrentHashMap<>();
    private final Map<String, GraphEdge> edges = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> adjacency = new ConcurrentHashMap<>();
    private final Map<String, SyndicateCluster> clusters = new ConcurrentHashMap<>();
    private final Set<String> quarantinedClusterIds = ConcurrentHashMap.newKeySet();

    @Autowired
    public GraphIntelligenceService(
            @Autowired(required = false) JdbcClient jdbcClient,
            @Autowired(required = false) DynamicWafService dynamicWafService,
            @Autowired(required = false) TokenRevocationService tokenRevocationService) {
        this.jdbcClient = jdbcClient;
        this.dynamicWafService = dynamicWafService;
        this.tokenRevocationService = tokenRevocationService;

        initBaselineGraph();
    }

    private void initBaselineGraph() {
        // Pre-seed realistic banking threat graph containing known fraud rings and benign flows
        Instant now = Instant.now();

        // Syndicate Ring 1: Distributed BOLA Exfiltration Campaign
        String ip1 = "198.51.100.24";
        String ip2 = "198.51.100.25";
        String ip3 = "198.51.100.26";
        String attackerSub = "sub-attacker-alpha";
        String victimCust1 = "c1000000-0000-4000-8000-000000000001";
        String victimCust2 = "c2000000-0000-4000-8000-000000000002";
        String route1 = "GET /api/v1/customers/" + victimCust1;
        String route2 = "GET /api/v1/customers/" + victimCust2;

        addNode("ip:" + ip1, NodeType.IP_ADDRESS, ip1, 88.0, Map.of("asn", "AS13335", "location", "Frankfurt, DE"));
        addNode("ip:" + ip2, NodeType.IP_ADDRESS, ip2, 92.0, Map.of("asn", "AS13335", "location", "Amsterdam, NL"));
        addNode("ip:" + ip3, NodeType.IP_ADDRESS, ip3, 85.0, Map.of("asn", "AS16509", "location", "Dublin, IE"));
        addNode("sub:" + attackerSub, NodeType.JWT_SUBJECT, "Attacker Alpha", 95.0, Map.of("role", "ROLE_CUSTOMER", "tenantId", "tenant-fintech-us"));
        addNode("cust:" + victimCust1, NodeType.CUSTOMER_ID, "Victim Customer #01", 70.0, Map.of("tier", "PLATINUM"));
        addNode("cust:" + victimCust2, NodeType.CUSTOMER_ID, "Victim Customer #02", 70.0, Map.of("tier", "GOLD"));
        addNode("route:" + route1, NodeType.API_ROUTE, route1, 40.0, Map.of("service", "customer-service"));
        addNode("route:" + route2, NodeType.API_ROUTE, route2, 40.0, Map.of("service", "customer-service"));

        addEdge("ip:" + ip1, "sub:" + attackerSub, EdgeType.AUTHED_FROM, 3.0, 15, now.minusSeconds(300), Map.of());
        addEdge("ip:" + ip2, "sub:" + attackerSub, EdgeType.AUTHED_FROM, 4.0, 22, now.minusSeconds(180), Map.of());
        addEdge("ip:" + ip3, "sub:" + attackerSub, EdgeType.AUTHED_FROM, 2.0, 8, now.minusSeconds(60), Map.of());
        addEdge("sub:" + attackerSub, "cust:" + victimCust1, EdgeType.TARGETED, 5.0, 12, now.minusSeconds(120), Map.of("anomaly", "BOLA_ATTACK"));
        addEdge("sub:" + attackerSub, "cust:" + victimCust2, EdgeType.TARGETED, 4.5, 9, now.minusSeconds(90), Map.of("anomaly", "BOLA_ATTACK"));
        addEdge("sub:" + attackerSub, "route:" + route1, EdgeType.ACCESSED, 3.0, 14, now.minusSeconds(120), Map.of());
        addEdge("sub:" + attackerSub, "route:" + route2, EdgeType.ACCESSED, 3.0, 11, now.minusSeconds(90), Map.of());

        // Syndicate Ring 2: Layered Money Mule Laundering Chain
        String muleAcc1 = "ACC-MULE-101";
        String muleAcc2 = "ACC-MULE-102";
        String muleAcc3 = "ACC-MULE-103";
        String exitAcc = "ACC-OFFSHORE-999";

        addNode("acc:" + muleAcc1, NodeType.ACCOUNT_ID, "Account " + muleAcc1, 65.0, Map.of("currency", "USD", "balance", 14500.0));
        addNode("acc:" + muleAcc2, NodeType.ACCOUNT_ID, "Account " + muleAcc2, 75.0, Map.of("currency", "USD", "balance", 14200.0));
        addNode("acc:" + muleAcc3, NodeType.ACCOUNT_ID, "Account " + muleAcc3, 80.0, Map.of("currency", "USD", "balance", 13800.0));
        addNode("acc:" + exitAcc, NodeType.ACCOUNT_ID, "Offshore " + exitAcc, 95.0, Map.of("currency", "USD", "balance", 42500.0));

        addEdge("acc:" + muleAcc1, "acc:" + muleAcc2, EdgeType.TRANSFERRED_TO, 8.0, 3, now.minusSeconds(600), Map.of("amountUsd", 14500.0, "amountInr", 14500.0 * INR_PER_USD));
        addEdge("acc:" + muleAcc2, "acc:" + muleAcc3, EdgeType.TRANSFERRED_TO, 7.5, 2, now.minusSeconds(400), Map.of("amountUsd", 14200.0, "amountInr", 14200.0 * INR_PER_USD));
        addEdge("acc:" + muleAcc3, "acc:" + exitAcc, EdgeType.TRANSFERRED_TO, 9.0, 4, now.minusSeconds(150), Map.of("amountUsd", 13800.0, "amountInr", 13800.0 * INR_PER_USD));

        // Connect attacker to mule account
        addEdge("sub:" + attackerSub, "acc:" + muleAcc1, EdgeType.ACCESSED, 4.0, 6, now.minusSeconds(350), Map.of("action", "DRAIN_FUNDS"));

        recalculateTopology();
    }

    public synchronized void addNode(String id, NodeType type, String label, double riskScore, Map<String, Object> metadata) {
        GraphNode existing = nodes.get(id);
        if (existing != null) {
            double maxRisk = Math.max(existing.riskScore(), riskScore);
            Map<String, Object> mergedMeta = new HashMap<>(existing.metadata());
            if (metadata != null) mergedMeta.putAll(metadata);
            nodes.put(id, new GraphNode(id, type, label, maxRisk, existing.clusterId(), existing.centralityScore(), mergedMeta));
        } else {
            nodes.put(id, new GraphNode(id, type, label, riskScore, null, 0.0, metadata != null ? metadata : Map.of()));
            adjacency.putIfAbsent(id, ConcurrentHashMap.newKeySet());
        }
    }

    public synchronized void addEdge(String source, String target, EdgeType type, double weight, int eventCount, Instant lastObserved, Map<String, Object> metadata) {
        String edgeId = source + "->" + type.name() + "->" + target;
        adjacency.computeIfAbsent(source, k -> ConcurrentHashMap.newKeySet()).add(target);
        adjacency.computeIfAbsent(target, k -> ConcurrentHashMap.newKeySet()).add(source);

        GraphEdge existing = edges.get(edgeId);
        if (existing != null) {
            edges.put(edgeId, new GraphEdge(edgeId, source, target, type, existing.weight() + weight, existing.eventCount() + eventCount, lastObserved, metadata != null ? metadata : existing.metadata()));
        } else {
            edges.put(edgeId, new GraphEdge(edgeId, source, target, type, weight, eventCount, lastObserved, metadata != null ? metadata : Map.of()));
        }
    }

    public synchronized void recalculateTopology() {
        // Connected component & modularity clustering
        Map<String, Integer> componentMap = new HashMap<>();
        int compId = 0;
        Set<String> visited = new HashSet<>();

        for (String nodeId : nodes.keySet()) {
            if (!visited.contains(nodeId)) {
                compId++;
                Queue<String> queue = new LinkedList<>();
                queue.add(nodeId);
                visited.add(nodeId);

                while (!queue.isEmpty()) {
                    String curr = queue.poll();
                    componentMap.put(curr, compId);

                    Set<String> neighbors = adjacency.getOrDefault(curr, Set.of());
                    for (String neighbor : neighbors) {
                        if (!visited.contains(neighbor)) {
                            visited.add(neighbor);
                            queue.add(neighbor);
                        }
                    }
                }
            }
        }

        // Build clusters
        Map<Integer, List<String>> clustersByComp = componentMap.entrySet().stream()
                .collect(Collectors.groupingBy(Map.Entry::getValue, Collectors.mapping(Map.Entry::getKey, Collectors.toList())));

        clusters.clear();
        int clusterNum = 1;
        Instant now = Instant.now();

        for (Map.Entry<Integer, List<String>> entry : clustersByComp.entrySet()) {
            List<String> memberIds = entry.getValue();
            if (memberIds.size() < 2) continue;

            String clusterId = String.format("SYND-RING-%03d", clusterNum++);
            int ips = (int) memberIds.stream().filter(id -> nodes.get(id).nodeType() == NodeType.IP_ADDRESS).count();
            int accounts = (int) memberIds.stream().filter(id -> nodes.get(id).nodeType() == NodeType.ACCOUNT_ID).count();
            int targets = (int) memberIds.stream().filter(id -> nodes.get(id).nodeType() == NodeType.CUSTOMER_ID).count();

            double totalUsd = 0.0;
            Set<String> memberSet = new HashSet<>(memberIds);
            for (GraphEdge e : edges.values()) {
                if (memberSet.contains(e.source()) && memberSet.contains(e.target())) {
                    Object usdObj = e.metadata().get("amountUsd");
                    if (usdObj instanceof Number n) {
                        totalUsd += n.doubleValue();
                    }
                }
            }

            String vector = "INTERCONNECTED_RESOURCE_CLUSTER";
            if (accounts >= 2 && totalUsd > 1000.0) {
                vector = "MONEY_MULE_TRANSFER_RING";
            } else if (ips >= 2 && targets >= 1) {
                vector = "DISTRIBUTED_BOLA_SYNDICATE";
            } else if (ips >= 3) {
                vector = "COORDINATED_BOTNET_PROBING";
            }

            double maxRisk = memberIds.stream().mapToDouble(id -> nodes.get(id).riskScore()).max().orElse(0.0);
            double avgRisk = memberIds.stream().mapToDouble(id -> nodes.get(id).riskScore()).average().orElse(0.0);
            double clusterRisk = Math.min(100.0, maxRisk * 0.7 + avgRisk * 0.3 + (ips > 2 ? 15.0 : 0.0));

            boolean isQuarantined = quarantinedClusterIds.contains(clusterId);
            SyndicateCluster cluster = new SyndicateCluster(
                    clusterId,
                    "Syndicate Ring #" + clusterId.substring(clusterId.lastIndexOf('-') + 1) + " (" + vector.replace('_', ' ') + ")",
                    Math.round(clusterRisk * 10.0) / 10.0,
                    memberIds.stream().sorted().toList(),
                    vector,
                    ips,
                    accounts,
                    Math.round(totalUsd * 100.0) / 100.0,
                    Math.round(totalUsd * INR_PER_USD * 100.0) / 100.0,
                    isQuarantined,
                    now
            );
            clusters.put(clusterId, cluster);

            // Update clusterId in nodes
            for (String m : memberIds) {
                GraphNode old = nodes.get(m);
                nodes.put(m, new GraphNode(old.id(), old.nodeType(), old.label(), old.riskScore(), clusterId, old.centralityScore(), old.metadata()));
            }
        }

        // Calculate degree centrality
        int totalN = nodes.size();
        double scale = totalN > 1 ? 1.0 / (totalN - 1) : 1.0;
        for (String nodeId : nodes.keySet()) {
            int degree = adjacency.getOrDefault(nodeId, Set.of()).size();
            double centScore = Math.round(degree * scale * 1000.0) / 1000.0;
            GraphNode old = nodes.get(nodeId);
            nodes.put(nodeId, new GraphNode(old.id(), old.nodeType(), old.label(), old.riskScore(), old.clusterId(), centScore, old.metadata()));
        }
    }

    public SecurityGraphTopology getTopology() {
        recalculateTopology();
        List<GraphNode> nodeList = new ArrayList<>(nodes.values());
        List<GraphEdge> edgeList = new ArrayList<>(edges.values());
        List<SyndicateCluster> clusterList = clusters.values().stream().sorted(Comparator.comparingDouble(SyndicateCluster::riskScore).reversed()).toList();

        return new SecurityGraphTopology(
                nodeList,
                edgeList,
                clusterList,
                nodeList.size(),
                edgeList.size(),
                clusterList.size(),
                Instant.now()
        );
    }

    public List<SyndicateCluster> getSyndicates() {
        recalculateTopology();
        return clusters.values().stream()
                .sorted(Comparator.comparingDouble(SyndicateCluster::riskScore).reversed())
                .toList();
    }

    public BlastRadiusReport getBlastRadius(String seedNodeId, int maxDepth) {
        if (!nodes.containsKey(seedNodeId)) {
            return new BlastRadiusReport(seedNodeId, null, 0, List.of(), 0.0, 0.0, List.of(), 0, List.of());
        }

        GraphNode seedNode = nodes.get(seedNodeId);
        Set<String> visited = new HashSet<>();
        visited.add(seedNodeId);

        Queue<Map.Entry<String, Integer>> queue = new LinkedList<>();
        queue.add(Map.entry(seedNodeId, 0));

        Set<String> reachableAccounts = new HashSet<>();
        List<String> compromisedEntities = new ArrayList<>();
        int maxHop = 0;

        while (!queue.isEmpty()) {
            Map.Entry<String, Integer> item = queue.poll();
            String currId = item.getKey();
            int depth = item.getValue();
            maxHop = Math.max(maxHop, depth);

            if (!currId.equals(seedNodeId)) {
                GraphNode currNode = nodes.get(currId);
                if (currNode != null) {
                    compromisedEntities.add(currNode.nodeType().name() + ":" + currNode.label());
                    if (currNode.nodeType() == NodeType.ACCOUNT_ID) {
                        reachableAccounts.add(currNode.label());
                    }
                }
            }

            if (depth < maxDepth) {
                for (String neighbor : adjacency.getOrDefault(currId, Set.of())) {
                    if (!visited.contains(neighbor)) {
                        visited.add(neighbor);
                        queue.add(Map.entry(neighbor, depth + 1));
                    }
                }
            }
        }

        double totalUsd = 0.0;
        for (GraphEdge e : edges.values()) {
            if (visited.contains(e.source()) && visited.contains(e.target())) {
                Object usdObj = e.metadata().get("amountUsd");
                if (usdObj instanceof Number n) {
                    totalUsd += n.doubleValue();
                }
            }
        }

        List<String> quarantineCandidates = visited.stream()
                .filter(id -> id.equals(seedNodeId) || (nodes.containsKey(id) && nodes.get(id).riskScore() >= 50.0))
                .sorted()
                .toList();

        return new BlastRadiusReport(
                seedNodeId,
                seedNode.nodeType(),
                visited.size() - 1,
                reachableAccounts.stream().sorted().toList(),
                Math.round(totalUsd * 100.0) / 100.0,
                Math.round(totalUsd * INR_PER_USD * 100.0) / 100.0,
                compromisedEntities.stream().sorted().toList(),
                maxHop,
                quarantineCandidates
        );
    }

    public synchronized boolean quarantineCluster(String clusterId, QuarantineClusterRequest request) {
        SyndicateCluster cluster = clusters.get(clusterId);
        if (cluster == null) return false;

        quarantinedClusterIds.add(clusterId);
        log.warn("Quarantining Syndicate Cluster {}: {}", clusterId, request.reason());

        // Autonomous mitigation integration with SOAR
        for (String nodeId : cluster.nodeIds()) {
            GraphNode node = nodes.get(nodeId);
            if (node == null) continue;

            if (node.nodeType() == NodeType.IP_ADDRESS && request.banIps() && dynamicWafService != null) {
                dynamicWafService.addBan(node.label(), "Quarantined via Graph Syndicate Ring " + clusterId + ": " + request.reason(), clusterId, Duration.ofDays(7), "GRAPH_SYNDICATE_QUARANTINE");
                log.info("SOAR WAF Ban dispatched for IP {} from cluster {}", node.label(), clusterId);
            }

            if (node.nodeType() == NodeType.JWT_SUBJECT && request.revokeTokens() && tokenRevocationService != null) {
                tokenRevocationService.revokeSubject(node.label(), "Quarantined via Graph Syndicate Ring " + clusterId + ": " + request.reason(), Duration.ofHours(24));
                log.info("SOAR Token Revocation dispatched for subject {} from cluster {}", node.label(), clusterId);
            }
        }

        recalculateTopology();
        return true;
    }
}
