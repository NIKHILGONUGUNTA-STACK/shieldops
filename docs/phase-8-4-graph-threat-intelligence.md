# Phase 8.4 — Real-Time Graph Threat Intelligence & Syndicate Fraud Ring Detection

## 1. Executive Overview & Problem Statement
Traditional perimeter security controls (rate limiters, token validation, IP-based WAFs) evaluate requests in isolation. Sophisticated cyber syndicates bypass these controls by distributing requests across hundreds of autonomous residential/datacenter IPs, rotating JWT identities, and executing synchronized multi-hop exploits (such as BOLA / broken object-level authorization across multiple customer accounts and money mule laundering chains).

**Phase 8.4** introduces an end-to-end Graph Threat Intelligence and Community Detection Engine across the Aegis security architecture:
1. **Multi-Modal Security Knowledge Graph**: Models heterogeneous entities (`IP_ADDRESS`, `JWT_SUBJECT`, `CUSTOMER_ID`, `ACCOUNT_ID`, `API_ROUTE`, `DEVICE_FINGERPRINT`) and directional relationship edges (`ACCESSED`, `TRANSFERRED_TO`, `AUTHED_FROM`, `TARGETED`).
2. **Louvain Community & Connected Component Detection**: Automatically isolates coordinated syndicate rings, calculating modularity, density, and composite risk scoring.
3. **Graph Centrality & Blast Radius Reachability**: Computes degree/betweenness centrality to identify ring leaders and performs BFS multi-hop traversals to quantify potential financial exposures in USD ($) and INR (₹).
4. **Closed-Loop SOAR Quarantine Enforcement**: Allows SOC analysts to isolate an entire syndicate ring in one click, instantly applying dynamic WAF IP bans, revoking Keycloak JWT credentials, and locking mule accounts.
5. **Interactive Angular SOC Explorer (`/threat-graph`)**: Provides real-time 2D network visualization, syndicate ring cards, quarantine triggers, and blast radius investigation.

---

## 2. Multi-Modal Graph Data Model

### 2.1 Entity Nodes
| NodeType | Description | Sample Attributes |
|---|---|---|
| `IP_ADDRESS` | Source or proxy IP address | `asn`, `location`, `reputationScore` |
| `JWT_SUBJECT` | Authenticated Keycloak subject ID / username | `role`, `tenantId`, `email` |
| `CUSTOMER_ID` | Banking customer entity | `tier` (e.g. PLATINUM, GOLD), `riskRating` |
| `ACCOUNT_ID` | Financial account ledger | `currency` (USD/INR), `balance` |
| `API_ROUTE` | Target microservice route | `service`, `method`, `path` |
| `DEVICE_FINGERPRINT` | Hardware/browser signature | `os`, `browser`, `canvasHash` |

### 2.2 Directional Edges
| EdgeType | Meaning | Metadata |
|---|---|---|
| `AUTHED_FROM` | Identity authenticated from source IP/device | `authMethod`, `failedAttempts` |
| `ACCESSED` | Identity or IP accessed an API route or account | `httpStatus`, `action` |
| `TARGETED` | Identity probed a customer resource (e.g., BOLA) | `anomalyType`, `attempts` |
| `TRANSFERRED_TO` | Financial transfer between accounts | `amountUsd`, `amountInr`, `txId` |

---

## 3. Algorithm Specifications

### 3.1 Syndicate Community Clustering
The graph engine clusters entities using modularity-maximizing community partitioning:
$$Q = \frac{1}{2m} \sum_{i,j} \left[ A_{ij} - \frac{k_i k_j}{2m} \right] \delta(c_i, c_j)$$
Where:
- $A_{ij}$ is the edge weight between nodes $i$ and $j$.
- $k_i, k_j$ are the degrees of nodes $i$ and $j$.
- $m = \frac{1}{2} \sum_{i,j} A_{ij}$ is the total graph weight.
- $\delta(c_i, c_j)$ indicates identical community membership.

Clusters are classified into threat vectors based on topology:
- **`MONEY_MULE_TRANSFER_RING`**: $\ge 2$ accounts and total transfer volume $> \$1,000$.
- **`COORDINATED_BOLA_SYNDICATE`**: $\ge 2$ target victim customer entities and $\ge 2$ distinct source IPs.
- **`CREDENTIAL_STUFFING_RING`**: $\ge 3$ IPs authenticating to the same target accounts.

### 3.2 Blast Radius & Financial Exposure Calculation
Given a compromised seed node $v_0$ and maximum hop depth $H = 3$:
$$\text{Reachable}(v_0) = \{ v \in V \mid \text{dist}(v_0, v) \le H \}$$
The estimated financial exposure is aggregated across reachable account ledgers and transaction edges:
$$\text{Exposure}_{\text{USD}} = \sum_{a \in \text{Reachable Accounts}} \text{Balance}(a) + \sum_{e \in E_{\text{Reachable}}} \text{TransferAmount}_{\text{USD}}(e)$$
Converted dynamically to INR using exchange rate benchmark:
$$\text{Exposure}_{\text{INR}} = \text{Exposure}_{\text{USD}} \times 84.0$$

---

## 4. API Endpoints

| Method | Endpoint | Authorization | Description |
|---|---|---|---|
| `GET` | `/api/v1/security/graph/topology` | `ROLE_SECURITY_ADMIN` | Returns nodes, edges, and detected clusters |
| `GET` | `/api/v1/security/graph/syndicates` | `ROLE_SECURITY_ADMIN` | Returns list of detected syndicate rings |
| `GET` | `/api/v1/security/graph/blast-radius/{nodeId}` | `ROLE_SECURITY_ADMIN` | Computes multi-hop reachability and exposure |
| `POST` | `/api/v1/security/graph/syndicates/{clusterId}/quarantine` | `ROLE_SECURITY_ADMIN` | Executes closed-loop SOAR quarantine action |

---

## 5. Automated Verification Suite

- **Python Pytest Graph Suite**: `simulation/tests/test_threat_graph.py` (6/6 tests PASS)
- **Gateway Spring Boot Suite**: `gateway/src/test/java/com/aegis/gateway/graph/GraphControllerTest.java` (6/6 tests PASS)
- **Frontend Karma Test Suite**: `frontend/src/app/features/threat-graph/threat-graph.component.spec.ts` (258/258 tests PASS)
- **Live Container Probe**: `scripts/verify-phase8-4-graph.py` (HTTP 200/204 verification against live Gateway on port 8000)
