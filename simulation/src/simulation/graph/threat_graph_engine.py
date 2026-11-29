"""
Threat Graph Intelligence Engine: Builds multi-modal API security graph,
executes Louvain modularity community detection, calculates centrality metrics,
and evaluates financial blast radius.
"""

from collections import defaultdict, deque
from datetime import datetime, timezone
import math
from typing import Dict, List, Optional, Set, Tuple

from .models import (
    NodeType,
    EdgeType,
    GraphNode,
    GraphEdge,
    SyndicateCluster,
    BlastRadiusReport,
    SecurityGraphTopology,
)

INR_PER_USD = 84.0


class ThreatGraphEngine:
    """In-memory security graph analytics engine for fraud ring detection and blast radius analysis."""

    def __init__(self):
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: Dict[str, GraphEdge] = {}
        self.adjacency: Dict[str, Set[str]] = defaultdict(set)
        self.edge_weights: Dict[Tuple[str, str], float] = defaultdict(float)
        self.clusters: Dict[str, SyndicateCluster] = {}
        self.quarantined_clusters: Set[str] = set()

    def add_node(
        self,
        node_id: str,
        node_type: NodeType,
        label: str,
        risk_score: float = 0.0,
        metadata: Optional[Dict] = None,
    ) -> GraphNode:
        """Upsert a graph vertex."""
        if node_id in self.nodes:
            existing = self.nodes[node_id]
            existing.riskScore = max(existing.riskScore, risk_score)
            if metadata:
                existing.metadata.update(metadata)
            return existing

        node = GraphNode(
            id=node_id,
            nodeType=node_type,
            label=label,
            riskScore=risk_score,
            metadata=metadata or {},
        )
        self.nodes[node_id] = node
        return node

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        edge_type: EdgeType,
        weight: float = 1.0,
        metadata: Optional[Dict] = None,
        observed_at: Optional[str] = None,
    ) -> GraphEdge:
        """Upsert a directed weighted edge."""
        edge_id = f"{source_id}->{edge_type.value}->{target_id}"
        now_iso = observed_at or datetime.now(timezone.utc).isoformat()

        self.adjacency[source_id].add(target_id)
        self.adjacency[target_id].add(source_id)  # Bi-directional connectivity for community detection
        self.edge_weights[(source_id, target_id)] += weight
        self.edge_weights[(target_id, source_id)] += weight

        if edge_id in self.edges:
            existing = self.edges[edge_id]
            existing.weight += weight
            existing.eventCount += 1
            existing.lastObservedAt = now_iso
            if metadata:
                existing.metadata.update(metadata)
            return existing

        edge = GraphEdge(
            id=edge_id,
            source=source_id,
            target=target_id,
            edgeType=edge_type,
            weight=weight,
            eventCount=1,
            lastObservedAt=now_iso,
            metadata=metadata or {},
        )
        self.edges[edge_id] = edge
        return edge

    def ingest_telemetry_event(
        self,
        source_ip: str,
        subject: Optional[str],
        customer_id: Optional[str],
        route: str,
        http_method: str,
        status_code: int,
        timestamp: Optional[str] = None,
        anomaly_flags: Optional[str] = None,
    ):
        """Processes an incoming API telemetry event into graph nodes and relationships."""
        now_iso = timestamp or datetime.now(timezone.utc).isoformat()
        is_anomaly = anomaly_flags is not None and len(anomaly_flags.strip()) > 0
        base_risk = 75.0 if is_anomaly else (15.0 if status_code >= 400 else 0.0)

        # 1. IP Node
        ip_id = f"ip:{source_ip}"
        self.add_node(ip_id, NodeType.IP_ADDRESS, source_ip, risk_score=base_risk)

        # 2. API Route Node
        route_id = f"route:{http_method}:{route}"
        self.add_node(route_id, NodeType.API_ROUTE, f"{http_method} {route}")

        # Connect IP -> Route
        self.add_edge(
            ip_id,
            route_id,
            EdgeType.ACCESSED,
            weight=2.0 if is_anomaly else 1.0,
            metadata={"statusCode": status_code, "anomaly": anomaly_flags},
            observed_at=now_iso,
        )

        # 3. Subject / User Node (if authenticated)
        if subject:
            sub_id = f"sub:{subject}"
            self.add_node(sub_id, NodeType.JWT_SUBJECT, subject, risk_score=base_risk)
            self.add_edge(ip_id, sub_id, EdgeType.AUTHED_FROM, observed_at=now_iso)

            if customer_id and customer_id != subject:
                # Potential BOLA cross-access
                cust_id = f"cust:{customer_id}"
                self.add_node(
                    cust_id,
                    NodeType.CUSTOMER_ID,
                    f"Customer {customer_id[:8]}",
                    risk_score=85.0 if is_anomaly else 20.0,
                )
                self.add_edge(
                    sub_id,
                    cust_id,
                    EdgeType.TARGETED,
                    weight=5.0 if is_anomaly else 1.0,
                    metadata={"bola": True, "anomaly": anomaly_flags},
                    observed_at=now_iso,
                )

    def ingest_financial_transfer(
        self,
        source_account: str,
        dest_account: str,
        amount: float,
        currency: str = "USD",
        timestamp: Optional[str] = None,
        status: str = "COMPLETED",
    ):
        """Processes a financial ledger transfer into account nodes and TRANSFERRED_TO edges."""
        now_iso = timestamp or datetime.now(timezone.utc).isoformat()
        src_id = f"acc:{source_account}"
        dst_id = f"acc:{dest_account}"

        amount_usd = amount if currency.upper() == "USD" else (amount / INR_PER_USD)
        amount_inr = amount if currency.upper() == "INR" else (amount * INR_PER_USD)

        self.add_node(
            src_id,
            NodeType.ACCOUNT_ID,
            f"Account {source_account[:8]}",
            metadata={"accountNumber": source_account, "currency": currency},
        )
        self.add_node(
            dst_id,
            NodeType.ACCOUNT_ID,
            f"Account {dest_account[:8]}",
            metadata={"accountNumber": dest_account, "currency": currency},
        )

        self.add_edge(
            src_id,
            dst_id,
            EdgeType.TRANSFERRED_TO,
            weight=1.0 + math.log1p(amount_usd),
            metadata={
                "amountUsd": amount_usd,
                "amountInr": amount_inr,
                "status": status,
            },
            observed_at=now_iso,
        )

    def detect_syndicates(self, resolution: float = 1.0, min_cluster_size: int = 2) -> List[SyndicateCluster]:
        """
        Executes Louvain modularity optimization to partition the graph into tightly coupled
        syndicate rings, detecting coordinated attack clusters and money mule networks.
        """
        if not self.nodes:
            return []

        # Total graph edge weight
        total_weight = sum(self.edge_weights.values()) / 2.0
        if total_weight <= 0.0:
            total_weight = 1.0

        # Node degree weights (k_i)
        k_i = {n: sum(self.edge_weights[(n, neighbor)] for neighbor in self.adjacency[n]) for n in self.nodes}

        # Initialize each node in its own community
        communities = {n: i for i, n in enumerate(self.nodes.keys())}
        improved = True
        iterations = 0

        while improved and iterations < 15:
            improved = False
            iterations += 1

            for u in self.nodes.keys():
                current_comm = communities[u]
                best_comm = current_comm
                best_gain = 0.0

                # Calculate weights to neighboring communities
                neighbor_comms: Dict[int, float] = defaultdict(float)
                for v in self.adjacency[u]:
                    neighbor_comms[communities[v]] += self.edge_weights[(u, v)]

                # Sum of weights inside each community
                for comm, weight_to_comm in neighbor_comms.items():
                    if comm == current_comm:
                        continue
                    # Modularity gain ΔQ formulation with resolution
                    tot_c = sum(k_i[x] for x, c in communities.items() if c == comm)
                    gain = weight_to_comm - resolution * (k_i[u] * tot_c) / (2.0 * total_weight)

                    if gain > best_gain:
                        best_gain = gain
                        best_comm = comm

                if best_comm != current_comm and best_gain > 1e-4:
                    communities[u] = best_comm
                    improved = True

        # Group nodes by community id
        comm_nodes: Dict[int, List[str]] = defaultdict(list)
        for node_id, comm_id in communities.items():
            comm_nodes[comm_id].append(node_id)

        # Construct SyndicateCluster objects
        clusters: List[SyndicateCluster] = []
        cluster_idx = 1
        now_iso = datetime.now(timezone.utc).isoformat()

        for _, member_ids in comm_nodes.items():
            if len(member_ids) < min_cluster_size:
                continue

            ips = sum(1 for m in member_ids if self.nodes[m].nodeType == NodeType.IP_ADDRESS)
            accounts = sum(1 for m in member_ids if self.nodes[m].nodeType == NodeType.ACCOUNT_ID)
            bola_targets = sum(1 for m in member_ids if self.nodes[m].nodeType == NodeType.CUSTOMER_ID)

            # Calculate financial volume within this cluster
            total_vol_usd = 0.0
            total_vol_inr = 0.0
            cluster_set = set(member_ids)
            for edge in self.edges.values():
                if edge.source in cluster_set and edge.target in cluster_set:
                    total_vol_usd += edge.metadata.get("amountUsd", 0.0)
                    total_vol_inr += edge.metadata.get("amountInr", 0.0)

            # Determine Primary Threat Vector
            if accounts >= 2 and total_vol_usd > 1000.0:
                threat_vector = "MONEY_MULE_TRANSFER_RING"
            elif ips >= 2 and bola_targets >= 1:
                threat_vector = "DISTRIBUTED_BOLA_SYNDICATE"
            elif ips >= 3:
                threat_vector = "COORDINATED_BOTNET_PROBING"
            else:
                threat_vector = "INTERCONNECTED_RESOURCE_CLUSTER"

            # Compute risk score based on members and activity
            max_member_risk = max((self.nodes[m].riskScore for m in member_ids), default=0.0)
            avg_member_risk = sum(self.nodes[m].riskScore for m in member_ids) / len(member_ids)
            cluster_risk = min(100.0, max_member_risk * 0.7 + avg_member_risk * 0.3 + (15.0 if ips > 2 else 0.0))

            cluster_id = f"SYND-RING-{cluster_idx:03d}"
            cluster_idx += 1

            cluster = SyndicateCluster(
                id=cluster_id,
                name=f"Syndicate Ring #{cluster_id.split('-')[-1]} ({threat_vector.replace('_', ' ')})",
                riskScore=round(cluster_risk, 1),
                nodeIds=sorted(member_ids),
                primaryThreatVector=threat_vector,
                distinctIps=ips,
                distinctAccounts=accounts,
                totalFinancialVolumeUsd=round(total_vol_usd, 2),
                totalFinancialVolumeInr=round(total_vol_inr, 2),
                quarantined=cluster_id in self.quarantined_clusters,
                detectedAt=now_iso,
            )

            # Assign clusterId to nodes
            for m in member_ids:
                self.nodes[m].clusterId = cluster_id

            clusters.append(cluster)
            self.clusters[cluster_id] = cluster

        # Compute centrality scores for nodes
        self.calculate_centrality()
        return clusters

    def calculate_centrality(self) -> Dict[str, float]:
        """Computes Degree Centrality for all vertices to pinpoint command proxies and hub accounts."""
        if not self.nodes:
            return {}

        n_count = len(self.nodes)
        scale = 1.0 / (n_count - 1) if n_count > 1 else 1.0
        centrality_map = {}

        for node_id, neighbors in self.adjacency.items():
            deg_centrality = round(len(neighbors) * scale, 4)
            if node_id in self.nodes:
                self.nodes[node_id].centralityScore = deg_centrality
            centrality_map[node_id] = deg_centrality

        return centrality_map

    def compute_blast_radius(self, seed_node_id: str, max_depth: int = 3) -> BlastRadiusReport:
        """
        Executes a Breadth-First Search (BFS) starting from seed_node_id up to max_depth
        to compute reachability, identifying compromised accounts and financial exposure.
        """
        if seed_node_id not in self.nodes:
            return BlastRadiusReport(
                seedNodeId=seed_node_id,
                totalReachableNodes=0,
                maxHopDepth=0,
            )

        seed_node = self.nodes[seed_node_id]
        visited: Set[str] = {seed_node_id}
        queue: deque = deque([(seed_node_id, 0)])

        reachable_accounts: Set[str] = set()
        compromised_entities: List[str] = []
        total_vol_usd = 0.0
        total_vol_inr = 0.0
        max_hop_reached = 0

        while queue:
            curr_id, depth = queue.popleft()
            max_hop_reached = max(max_hop_reached, depth)

            if curr_id != seed_node_id:
                curr_node = self.nodes.get(curr_id)
                if curr_node:
                    compromised_entities.append(f"{curr_node.nodeType.value}:{curr_node.label}")
                    if curr_node.nodeType == NodeType.ACCOUNT_ID:
                        reachable_accounts.add(curr_node.label)

            if depth < max_depth:
                for neighbor_id in self.adjacency[curr_id]:
                    if neighbor_id not in visited:
                        visited.add(neighbor_id)
                        queue.append((neighbor_id, depth + 1))

        # Sum financial volume across all traversed edges within the reachable subgraph
        for edge in self.edges.values():
            if edge.source in visited and edge.target in visited:
                total_vol_usd += edge.metadata.get("amountUsd", 0.0)
                total_vol_inr += edge.metadata.get("amountInr", 0.0)

        quarantine_candidates = [n for n in visited if self.nodes[n].riskScore >= 50.0 or n == seed_node_id]

        return BlastRadiusReport(
            seedNodeId=seed_node_id,
            seedNodeType=seed_node.nodeType,
            totalReachableNodes=len(visited) - 1,
            reachableAccounts=sorted(list(reachable_accounts)),
            estimatedFinancialExposureUsd=round(total_vol_usd, 2),
            estimatedFinancialExposureInr=round(total_vol_inr, 2),
            compromisedEntities=sorted(compromised_entities),
            maxHopDepth=max_hop_reached,
            quarantineCandidateNodeIds=sorted(quarantine_candidates),
        )

    def quarantine_syndicate(self, cluster_id: str) -> bool:
        """Flags a syndicate ring as quarantined."""
        if cluster_id in self.clusters:
            self.clusters[cluster_id].quarantined = True
            self.quarantined_clusters.add(cluster_id)
            return True
        return False

    def export_topology(self) -> SecurityGraphTopology:
        """Serializes the complete current graph with clusters for REST API transmission."""
        now_iso = datetime.now(timezone.utc).isoformat()
        cluster_list = list(self.clusters.values())

        return SecurityGraphTopology(
            nodes=list(self.nodes.values()),
            edges=list(self.edges.values()),
            clusters=cluster_list,
            totalNodes=len(self.nodes),
            totalEdges=len(self.edges),
            totalClusters=len(cluster_list),
            analyzedAt=now_iso,
        )
