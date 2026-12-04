export interface NavItem {
  id: string;
  label: string;
  path: string;
  icon: string;
  availability: 'implemented' | 'planned';
  description: string;
  badge?: string;
}

export interface NavSection {
  id: string;
  title: string;
  items: NavItem[];
}

export const NAV_SECTIONS: NavSection[] = [
  {
    id: 'dashboard',
    title: 'DASHBOARD',
    items: [
      {
        id: 'overview',
        label: 'Overview',
        path: '/overview',
        icon: 'dashboard',
        availability: 'implemented',
        description: 'High-level SOC security posture, real-time threat KPIs, and recent alerts'
      }
    ]
  },
  {
    id: 'attacks',
    title: 'ATTACKS & INVESTIGATION',
    items: [
      {
        id: 'incidents',
        label: 'Incidents',
        path: '/incidents',
        icon: 'alert-triangle',
        availability: 'implemented',
        description: 'Interactive incident triage queue, server-side filtering, and status workflows'
      },
      {
        id: 'attack-activity',
        label: 'Attack Activity',
        path: '/attacks',
        icon: 'activity',
        availability: 'implemented',
        description: 'Live anomalous API event feed, top attacker source IPs, and attack vector telemetry'
      },
      {
        id: 'attack-campaigns',
        label: 'Attack Campaigns',
        path: '/campaigns',
        icon: 'git-merge',
        availability: 'implemented',
        description: 'Correlated multi-vector campaigns, multi-resource BOLA attacks, and campaign timelines'
      },
      {
        id: 'evidence-explorer',
        label: 'Evidence Explorer',
        path: '/evidence',
        icon: 'file-search',
        availability: 'implemented',
        description: 'Aggregated forensic evidence records, rule attributions, and contributing event correlation'
      },
      {
        id: 'threat-graph',
        label: 'Threat Graph',
        path: '/threat-graph',
        icon: 'git-branch',
        availability: 'implemented',
        badge: 'GRAPH',
        description: 'Multi-modal entity-relationship knowledge graph, Louvain syndicate fraud ring detection, and blast radius calculation'
      }
    ]
  },
  {
    id: 'api-security',
    title: 'API SECURITY',
    items: [
      {
        id: 'api-inventory',
        label: 'API Inventory',
        path: '/api-inventory',
        icon: 'layers',
        availability: 'implemented',
        description: 'Passive endpoint discovery, runtime service cataloging, and telemetry-derived inventory'
      },
      {
        id: 'api-events',
        label: 'API Event Explorer',
        path: '/events',
        icon: 'list-filter',
        availability: 'implemented',
        description: 'Raw API gateway telemetry explorer, composite filters, and slide-in inspection drawer'
      },
      {
        id: 'api-specs',
        label: 'API Specifications',
        path: '/api-specs',
        icon: 'file-code',
        availability: 'implemented',
        description: 'Persistent OpenAPI 3.0 / 3.1 specification import, contract parsing, and declared operations inventory'
      },
      {
        id: 'api-reconciliation',
        label: 'API Reconciliation',
        path: '/api-reconciliation',
        icon: 'git-compare',
        availability: 'implemented',
        description: 'Documented vs. observed contract reconciliation, coverage analysis, and drift detection'
      },
      {
        id: 'api-posture',
        label: 'Security Posture',
        path: '/api-posture',
        icon: 'shield-check',
        availability: 'implemented',
        description: 'Deterministic 6-dimension API security posture assessment, evidence coverage, and gap analysis'
      },
      {
        id: 'validation-guard',
        label: 'Schema & SSRF Guard',
        path: '/validation-guard',
        icon: 'shield-check',
        availability: 'implemented',
        description: 'Inline JSON mass-assignment protection and outbound SSRF URL defense telemetry'
      },
      {
        id: 'rate-limit-guard',
        label: 'Rate Limit Guard',
        path: '/rate-limit-guard',
        icon: 'shield-alert',
        availability: 'implemented',
        description: 'Atomic Redis Lua L7 rate limiting, 429 burst shedding, and quota tier policies'
      },
      {
        id: 'zero-trust-mesh',
        label: 'Zero-Trust Mesh',
        path: '/zero-trust-mesh',
        icon: 'lock',
        availability: 'implemented',
        description: 'Istio Strict mTLS PeerAuthentication, SPIFFE workload identity, and XFCC attestation'
      },
      {
        id: 'audit-chain',
        label: 'Audit Chain Verifier',
        path: '/audit-chain',
        icon: 'shield-check',
        availability: 'implemented',
        description: 'Tamper-evident SHA-256 audit ledger verification and dual-key HMAC rotation'
      },
      {
        id: 'policy-killswitch',
        label: 'Policy Kill-Switch',
        path: '/policy-killswitch',
        icon: 'shield-alert',
        availability: 'implemented',
        description: 'HA policy persistence, instant SHADOW_AUDIT_ONLY kill-switch, and canary rollback'
      },
      {
        id: 'sensitive-data',
        label: 'Sensitive Data Inventory',
        path: '/sensitive-data',
        icon: 'lock',
        availability: 'implemented',
        description: 'Deterministic field-level data sensitivity classification, schema confidence, and access policy inventory'
      },
      {
        id: 'data-leakage',
        label: 'Data Leakage & BOLA',
        path: '/data-leakage',
        icon: 'shield-alert',
        availability: 'implemented',
        description: 'Telemetry-driven data leakage detection, BOLA correlation, sensitive exposure, and bulk extraction analytics'
      },
      {
        id: 'data-access',
        label: 'Data Access Monitoring',
        path: '/data-access',
        icon: 'database',
        availability: 'implemented',
        description: 'Privacy-conscious telemetry model, token redaction, PII protection invariants, and payload inspection'
      },
      {
        id: 'financial-portfolio',
        label: 'Financial Portfolio',
        path: '/financial-portfolio',
        icon: 'credit-card',
        availability: 'implemented',
        badge: 'INR',
        description: 'Multi-currency account inventory, transaction activity, and customer balances with INR preferred presentation'
      }
    ]
  },
  {
    id: 'detection-response',
    title: 'DETECTION & RESPONSE',
    items: [
      {
        id: 'detection-rules',
        label: 'Detection Rules',
        path: '/detection-rules',
        icon: 'sliders',
        availability: 'implemented',
        description: 'Operational status, sliding windows, and trigger stats for all 6 ShieldOps detection rules'
      },
      {
        id: 'bola-detection',
        label: 'BOLA Detection',
        path: '/bola-detection',
        icon: 'shield-lock',
        availability: 'implemented',
        description: 'Dedicated Broken Object Level Authorization engine telemetry, anti-affinity isolation, and incidents'
      },
      {
        id: 'policy-decisions',
        label: 'Policy Decisions',
        path: '/policy-decisions',
        icon: 'scale',
        availability: 'implemented',
        description: 'Advisory non-blocking security decisions (LOG_ALERT) and rationale log'
      },
      {
        id: 'ml-anomalies',
        label: 'ML Anomaly Center',
        path: '/ml-anomalies',
        icon: 'activity',
        availability: 'implemented',
        badge: 'ML',
        description: 'Behavioral Markov API sequence trajectories, streaming volumetric outlier clusters, and workflow funnels'
      },
      {
        id: 'soar-automation',
        label: 'SOAR Automation',
        path: '/soar-automation',
        icon: 'shield-alert',
        availability: 'implemented',
        badge: 'SOAR',
        description: 'Autonomous closed-loop threat mitigation, dynamic WAF edge ban rules, cryptographic JWT revocation ledger, and adaptive MFA challenge gate'
      },
      {
        id: 'self-healing',
        label: 'Self-Healing AI Center',
        path: '/self-healing',
        icon: 'zap',
        availability: 'implemented',
        badge: 'AI',
        description: 'Autonomous Red Team mutation probing, candidate policy synthesis, shadow-mode evaluation, and zero-FP edge promotion'
      },
      {
        id: 'federation',
        label: 'Federated Consensus',
        path: '/federation',
        icon: 'globe',
        availability: 'implemented',
        badge: 'HA',
        description: 'Multi-region cross-cluster policy consensus, vector clocks, cryptographic Merkle state verification, and drift reconciliation'
      }
    ]
  },
  {
    id: 'governance-operations',
    title: 'GOVERNANCE & OPERATIONS',
    items: [
      {
        id: 'audit-history',
        label: 'Audit History',
        path: '/audit-history',
        icon: 'history',
        availability: 'implemented',
        description: 'Chronological timeline of analyst triage events and system incident lifecycle transitions'
      },
      {
        id: 'system-health',
        label: 'System Health',
        path: '/system-health',
        icon: 'cpu',
        availability: 'implemented',
        description: 'Live operational health of Gateway, Redis Stream, Postgres Flyway V3, and Keycloak tiers'
      },
      {
        id: 'soc-operations',
        label: 'SOC Operations & Observability',
        path: '/soc-operations',
        icon: 'activity',
        availability: 'implemented',
        badge: 'LIVE',
        description: 'Network intelligence, identity attribution, tenant telemetry, and deep infrastructure observability'
      },
      {
        id: 'simulation-center',
        label: 'Simulation Center',
        path: '/simulation',
        icon: 'play-circle',
        availability: 'implemented',
        description: 'Full-scale security traffic generation, campaign orchestration, and assertion verification'
      },
      {
        id: 'settings',
        label: 'Settings',
        path: '/settings',
        icon: 'settings',
        availability: 'implemented',
        description: 'Multi-tenant SaaS administration, outbound webhook alerting integrations, Keycloak PKCE client configs, and advisory mode invariant'
      }
    ]
  }
];
