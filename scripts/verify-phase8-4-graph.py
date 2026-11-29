import urllib.request
import urllib.parse
import json
import sys

def get_admin_token():
    urls = [
        "http://localhost:8080/realms/aegis-dev/protocol/openid-connect/token",
        "http://127.0.0.1:8080/realms/aegis-dev/protocol/openid-connect/token",
        "http://localhost:8484/realms/aegis-dev/protocol/openid-connect/token",
        "http://localhost:8000/realms/aegis-dev/protocol/openid-connect/token"
    ]
    data = urllib.parse.urlencode({
        "client_id": "aegis-local",
        "username": "admin",
        "password": "Password123!",
        "grant_type": "password"
    }).encode("utf-8")

    last_err = None
    for url in urls:
        try:
            req = urllib.request.Request(url, data=data, method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status == 200:
                    res = json.loads(resp.read().decode())
                    print(f"Acquired admin token successfully from {url}")
                    return res["access_token"]
        except Exception as e:
            last_err = e
            continue
    raise RuntimeError(f"Could not acquire Keycloak token: {last_err}")

def probe():
    token = get_admin_token()
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    base = "http://localhost:8000"
    
    # 1. Topology
    print("\nTesting GET /api/v1/security/graph/topology...")
    req = urllib.request.Request(f"{base}/api/v1/security/graph/topology", headers=headers)
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200, f"Expected 200, got {resp.status}"
        data = json.loads(resp.read().decode())
        nodes_len = len(data.get("nodes", []))
        edges_len = len(data.get("edges", []))
        clusters_len = len(data.get("clusters", []))
        print(f"Topology OK: {nodes_len} nodes, {edges_len} edges, {clusters_len} clusters")
        assert nodes_len > 0, "No nodes returned"
        assert edges_len > 0, "No edges returned"

    # 2. Syndicates
    print("\nTesting GET /api/v1/security/graph/syndicates...")
    req = urllib.request.Request(f"{base}/api/v1/security/graph/syndicates", headers=headers)
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200, f"Expected 200, got {resp.status}"
        clusters = json.loads(resp.read().decode())
        print(f"Syndicates OK: {len(clusters)} syndicate rings returned")
        assert len(clusters) >= 1, "Expected at least 1 syndicate ring"
        first = clusters[0]
        print(f"  First cluster: {first['id']} - '{first['name']}' (Risk: {first['riskScore']:.2f}, quarantined={first['quarantined']})")
        print(f"  Threat Vector: {first['primaryThreatVector']}, USD: ${first['totalFinancialVolumeUsd']:,.2f}, INR: Rs.{first['totalFinancialVolumeInr']:,.2f}")

    # 3. Blast Radius
    print("\nTesting GET /api/v1/security/graph/blast-radius/sub:sub-attacker-alpha...")
    req = urllib.request.Request(f"{base}/api/v1/security/graph/blast-radius/sub:sub-attacker-alpha", headers=headers)
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200, f"Expected 200, got {resp.status}"
        blast = json.loads(resp.read().decode())
        print(f"Blast Radius OK: Seed Node={blast['seedNodeId']} ({blast['seedNodeType']})")
        print(f"  Total Reachable Nodes={blast['totalReachableNodes']}")
        print(f"  Reachable Accounts={blast.get('reachableAccounts', [])}")
        print(f"  Estimated Financial Exposure=${blast.get('estimatedFinancialExposureUsd', 0):,.2f} / Rs.{blast.get('estimatedFinancialExposureInr', 0):,.2f}")
        print(f"  Quarantine Candidates={blast.get('quarantineCandidateNodeIds', [])}")

    # 4. Quarantine Cluster
    print("\nTesting POST /api/v1/security/graph/syndicates/SYND-RING-001/quarantine...")
    payload = json.dumps({"reason": "Automated SOC Quarantine Test Trigger"}).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/api/v1/security/graph/syndicates/SYND-RING-001/quarantine",
        data=payload,
        headers=headers,
        method="POST"
    )
    with urllib.request.urlopen(req) as resp:
        print(f"Quarantine Response status: {resp.status}")
        assert resp.status in (200, 204), f"Expected 200 or 204, got {resp.status}"

    # 5. Verify Quarantine Status
    print("\nVerifying cluster quarantine status...")
    req = urllib.request.Request(f"{base}/api/v1/security/graph/syndicates", headers=headers)
    with urllib.request.urlopen(req) as resp:
        clusters = json.loads(resp.read().decode())
        c1 = next((c for c in clusters if c["id"] == "SYND-RING-001"), None)
        assert c1 is not None, "SYND-RING-001 not found"
        print(f"Cluster SYND-RING-001 quarantined={c1['quarantined']} (Expected: True)")
        assert c1["quarantined"] is True, "Cluster should be marked quarantined"

    # 6. Check Evidence endpoint
    print("\nVerifying GET /api/v1/security/evidence...")
    req = urllib.request.Request(f"{base}/api/v1/security/evidence", headers=headers)
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200, f"Expected 200, got {resp.status}"
        ev = json.loads(resp.read().decode())
        ev_items = ev.get("evidence", []) if isinstance(ev, dict) else ev
        print(f"Evidence OK: {len(ev_items)} items")

    print("\n=======================================================")
    print("ALL LIVE GRAPH & SOC ENDPOINTS VERIFIED SUCCESSFULLY!")
    print("=======================================================")

if __name__ == "__main__":
    probe()
