"""
Data models for Phase 8.4 Graph Threat Intelligence & Syndicate Detection.
"""

from enum import Enum
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field


class NodeType(str, Enum):
    IP_ADDRESS = "IP_ADDRESS"
    JWT_SUBJECT = "JWT_SUBJECT"
    CUSTOMER_ID = "CUSTOMER_ID"
    ACCOUNT_ID = "ACCOUNT_ID"
    API_ROUTE = "API_ROUTE"
    DEVICE_FINGERPRINT = "DEVICE_FINGERPRINT"


class EdgeType(str, Enum):
    ACCESSED = "ACCESSED"
    TRANSFERRED_TO = "TRANSFERRED_TO"
    AUTHED_FROM = "AUTHED_FROM"
    TARGETED = "TARGETED"


class GraphNode(BaseModel):
    id: str
    nodeType: NodeType
    label: str
    riskScore: float = Field(default=0.0, ge=0.0, le=100.0)
    clusterId: Optional[str] = None
    centralityScore: float = Field(default=0.0, ge=0.0)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    edgeType: EdgeType
    weight: float = Field(default=1.0, ge=0.0)
    eventCount: int = Field(default=1, ge=1)
    lastObservedAt: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SyndicateCluster(BaseModel):
    id: str
    name: str
    riskScore: float = Field(ge=0.0, le=100.0)
    nodeIds: List[str] = Field(default_factory=list)
    primaryThreatVector: str
    distinctIps: int = 0
    distinctAccounts: int = 0
    totalFinancialVolumeUsd: float = 0.0
    totalFinancialVolumeInr: float = 0.0
    quarantined: bool = False
    detectedAt: str


class BlastRadiusReport(BaseModel):
    seedNodeId: str
    seedNodeType: Optional[NodeType] = None
    totalReachableNodes: int = 0
    reachableAccounts: List[str] = Field(default_factory=list)
    estimatedFinancialExposureUsd: float = 0.0
    estimatedFinancialExposureInr: float = 0.0
    compromisedEntities: List[str] = Field(default_factory=list)
    maxHopDepth: int = 0
    quarantineCandidateNodeIds: List[str] = Field(default_factory=list)


class SecurityGraphTopology(BaseModel):
    nodes: List[GraphNode] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)
    clusters: List[SyndicateCluster] = Field(default_factory=list)
    totalNodes: int = 0
    totalEdges: int = 0
    totalClusters: int = 0
    analyzedAt: str
