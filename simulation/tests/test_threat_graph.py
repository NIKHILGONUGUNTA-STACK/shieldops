"""
Phase 8.4: Unit & algorithmic verification tests for Threat Graph Engine.
"""

import pytest
from simulation.graph.threat_graph_engine import ThreatGraphEngine
from simulation.graph.models import NodeType, EdgeType


def test_graph_node_and_edge_ingestion():
    engine = ThreatGraphEngine()
    
    # Ingest telemetry
    engine.ingest_telemetry_event(
        source_ip="198.51.100.10",
        subject="sub-attacker-1",
        customer_id="cust-victim-1",
        route="/api/v1/customers/cust-victim-1",
        http_method="GET",
        status_code=200,
        anomaly_flags="BOLA_CROSS_ACCOUNT_PROBE",
    )
    
    assert "ip:198.51.100.10" in engine.nodes
    assert "sub:sub-attacker-1" in engine.nodes
    assert "cust:cust-victim-1" in engine.nodes
    assert "route:GET:/api/v1/customers/cust-victim-1" in engine.nodes
    
    # Check node risk
    ip_node = engine.nodes["ip:198.51.100.10"]
    assert ip_node.nodeType == NodeType.IP_ADDRESS
    assert ip_node.riskScore == 75.0
    
    # Ingest financial transfer
    engine.ingest_financial_transfer(
        source_account="ACC-SOURCE-1",
        dest_account="ACC-DEST-1",
        amount=5000.0,
        currency="USD",
    )
    assert "acc:ACC-SOURCE-1" in engine.nodes
    assert "acc:ACC-DEST-1" in engine.nodes


def test_louvain_syndicate_cluster_detection():
    engine = ThreatGraphEngine()

    # Syndicate Ring 1: 3 IPs coordinated in a BOLA campaign against 2 victims
    for ip in ["192.168.1.101", "192.168.1.102", "192.168.1.103"]:
        engine.ingest_telemetry_event(
            source_ip=ip,
            subject="sub-syndicate-boss",
            customer_id="victim-alpha",
            route="/api/v1/accounts/victim-alpha",
            http_method="GET",
            status_code=403,
            anomaly_flags="BOLA_SUSPECT",
        )
        engine.ingest_telemetry_event(
            source_ip=ip,
            subject="sub-syndicate-boss",
            customer_id="victim-beta",
            route="/api/v1/accounts/victim-beta",
            http_method="GET",
            status_code=403,
            anomaly_flags="BOLA_SUSPECT",
        )

    # Syndicate Ring 2: Money Mule account transfer chain
    engine.ingest_financial_transfer("ACC-MULE-1", "ACC-MULE-2", amount=12000.0, currency="USD")
    engine.ingest_financial_transfer("ACC-MULE-2", "ACC-MULE-3", amount=11500.0, currency="USD")
    engine.ingest_financial_transfer("ACC-MULE-3", "ACC-MULE-4", amount=11000.0, currency="USD")

    syndicates = engine.detect_syndicates(resolution=1.0, min_cluster_size=2)
    assert len(syndicates) >= 2

    threat_vectors = [s.primaryThreatVector for s in syndicates]
    assert any("BOLA" in tv or "BOTNET" in tv for tv in threat_vectors)
    assert any("MULE" in tv or "TRANSFER" in tv for tv in threat_vectors)


def test_centrality_hub_identification():
    engine = ThreatGraphEngine()

    # Star topology: Hub node connects to 5 spoke nodes
    hub_id = "ip:master-c2-proxy"
    engine.add_node(hub_id, NodeType.IP_ADDRESS, "Master C2 Proxy", risk_score=95.0)

    for i in range(5):
        spoke_id = f"sub:agent-{i}"
        engine.add_node(spoke_id, NodeType.JWT_SUBJECT, f"Agent {i}")
        engine.add_edge(hub_id, spoke_id, EdgeType.AUTHED_FROM)

    centralities = engine.calculate_centrality()
    assert centralities[hub_id] > centralities["sub:agent-0"]
    assert engine.nodes[hub_id].centralityScore == 1.0


def test_blast_radius_calculation():
    engine = ThreatGraphEngine()

    # Hop 0: Compromised IP
    ip = "10.0.0.99"
    # Hop 1: Compromised User
    sub = "compromised-admin"
    # Hop 2: Impacted Accounts
    engine.ingest_telemetry_event(
        source_ip=ip,
        subject=sub,
        customer_id="cust-target-1",
        route="/api/v1/customers",
        http_method="GET",
        status_code=200,
        anomaly_flags="PRIVILEGE_ABUSE",
    )
    # Hop 3: Transfers out of target account
    engine.ingest_financial_transfer("ACC-VICTIM", "ACC-LAUNDERER", amount=1500.0, currency="USD")
    # Link admin to account
    engine.add_edge(f"sub:{sub}", "acc:ACC-VICTIM", EdgeType.ACCESSED)

    report = engine.compute_blast_radius(f"ip:{ip}", max_depth=3)

    assert report.seedNodeId == f"ip:{ip}"
    assert report.totalReachableNodes >= 3
    assert "ACC-VICTIM" in report.reachableAccounts or "Account ACC-VICT" in str(report.reachableAccounts)
    assert report.estimatedFinancialExposureUsd == 1500.0
    assert report.estimatedFinancialExposureInr == 1500.0 * 84.0
    assert report.maxHopDepth >= 2


def test_quarantine_syndicate_cluster():
    engine = ThreatGraphEngine()

    engine.ingest_financial_transfer("ACC-1", "ACC-2", amount=2000.0, currency="USD")
    syndicates = engine.detect_syndicates(min_cluster_size=2)
    assert len(syndicates) >= 1

    cluster_id = syndicates[0].id
    assert not syndicates[0].quarantined

    success = engine.quarantine_syndicate(cluster_id)
    assert success is True
    assert engine.clusters[cluster_id].quarantined is True


def test_export_topology():
    engine = ThreatGraphEngine()
    engine.ingest_telemetry_event("127.0.0.1", "sub-1", "cust-1", "/api/v1/test", "GET", 200)
    engine.detect_syndicates(min_cluster_size=2)

    topology = engine.export_topology()
    assert topology.totalNodes == len(engine.nodes)
    assert topology.totalEdges == len(engine.edges)
    assert topology.totalClusters == len(engine.clusters)
    assert topology.analyzedAt is not None
