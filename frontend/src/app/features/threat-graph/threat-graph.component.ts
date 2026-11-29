import { Component, OnInit, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { SecurityApiService } from '../../core/services/security-api.service';
import {
  SecurityGraphTopology,
  GraphNode,
  GraphEdge,
  SyndicateCluster,
  BlastRadiusReport,
  ProblemDetail
} from '../../core/models/security.models';

interface VisualNode extends GraphNode {
  x: number;
  y: number;
}

@Component({
  selector: 'app-threat-graph',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="soc-page-container">
      <!-- Header Row -->
      <div class="soc-header-row">
        <div>
          <h1 class="soc-title">Real-Time Threat Graph Intelligence & Syndicate Ring Detection</h1>
          <p class="soc-subtitle">
            Multi-modal entity-relationship graph, Louvain modularity clustering for fraud syndicates, and financial blast radius reachability.
          </p>
        </div>

        <div class="header-stat-pills" *ngIf="topology">
          <div class="soc-stat-pill">
            <div class="soc-stat-icon cyan">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <circle cx="12" cy="12" r="3"></circle>
                <path d="M3 12h3m12 0h3M12 3v3m0 12v3"></path>
              </svg>
            </div>
            <div class="soc-stat-content">
              <span class="soc-stat-val">{{ topology.totalNodes }}</span>
              <span class="soc-stat-sub">Entities (Nodes)</span>
            </div>
          </div>

          <div class="soc-stat-pill">
            <div class="soc-stat-icon purple">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <line x1="6" y1="3" x2="6" y2="15"></line>
                <circle cx="18" cy="6" r="3"></circle>
                <circle cx="6" cy="18" r="3"></circle>
                <path d="M18 9a9 9 0 0 1-9 9"></path>
              </svg>
            </div>
            <div class="soc-stat-content">
              <span class="soc-stat-val">{{ topology.totalEdges }}</span>
              <span class="soc-stat-sub">Correlations (Edges)</span>
            </div>
          </div>

          <div class="soc-stat-pill">
            <div class="soc-stat-icon crimson">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <polygon points="12 2 2 7 12 12 22 7 12 2"></polygon>
                <polyline points="2 17 12 22 22 17"></polyline>
                <polyline points="2 12 12 17 22 12"></polyline>
              </svg>
            </div>
            <div class="soc-stat-content">
              <span class="soc-stat-val">{{ topology.totalClusters }}</span>
              <span class="soc-stat-sub">Syndicate Rings</span>
            </div>
          </div>

          <div class="soc-stat-pill">
            <div class="soc-stat-icon emerald">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
              </svg>
            </div>
            <div class="soc-stat-content">
              <span class="soc-stat-val">{{ quarantinedCount }}</span>
              <span class="soc-stat-sub">Quarantined</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Navigation Tabs -->
      <div class="soc-tabs-nav">
        <button
          class="soc-tab-btn"
          [class.active]="activeTab === 'topology'"
          (click)="activeTab = 'topology'"
        >
          Interactive Graph Topology
        </button>
        <button
          class="soc-tab-btn"
          [class.active]="activeTab === 'syndicates'"
          (click)="activeTab = 'syndicates'"
        >
          Syndicate Rings ({{ syndicates.length }})
        </button>
        <button
          class="soc-tab-btn"
          [class.active]="activeTab === 'blast-radius'"
          (click)="activeTab = 'blast-radius'"
        >
          Blast Radius Explorer
        </button>
      </div>

      <!-- Loading / Error States -->
      <div *ngIf="loading" class="soc-loading-state">
        <div class="spinner"></div>
        <p>Synthesizing threat graph topology and Louvain community clusters...</p>
      </div>

      <div *ngIf="error" class="soc-error-banner">
        <span>{{ error.detail || 'Failed to load graph intelligence data.' }}</span>
        <button class="btn btn-secondary btn-sm" (click)="loadGraphData()">Retry</button>
      </div>

      <!-- Tab 1: Interactive Graph Topology -->
      <div *ngIf="!loading && activeTab === 'topology'" class="tab-pane">
        <div class="graph-layout-grid">
          <!-- SVG Network Canvas -->
          <div class="soc-card graph-canvas-card">
            <div class="card-header-bar">
              <div class="header-left">
                <span class="card-badge">2D TOPOLOGY PROJECTION</span>
                <span class="text-muted text-xs ml-2">Click any node to evaluate blast radius</span>
              </div>
              <div class="legend-pills">
                <span class="legend-pill"><span class="dot ip"></span> IP</span>
                <span class="legend-pill"><span class="dot sub"></span> Subject</span>
                <span class="legend-pill"><span class="dot cust"></span> Customer</span>
                <span class="legend-pill"><span class="dot acc"></span> Account</span>
                <span class="legend-pill"><span class="dot route"></span> Route</span>
              </div>
            </div>

            <div class="svg-container">
              <svg width="100%" height="520" viewBox="0 0 900 520" class="graph-svg">
                <defs>
                  <marker id="arrow" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#475569" />
                  </marker>
                  <marker id="arrow-crimson" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#f43f5e" />
                  </marker>
                  <marker id="arrow-emerald" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#10b981" />
                  </marker>
                  <filter id="neon-glow" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="4" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>
                </defs>

                <!-- Edges -->
                <g class="edges-group">
                  <line
                    *ngFor="let edge of topology?.edges"
                    [attr.x1]="getNodeX(edge.source)"
                    [attr.y1]="getNodeY(edge.source)"
                    [attr.x2]="getNodeX(edge.target)"
                    [attr.y2]="getNodeY(edge.target)"
                    [attr.stroke]="getEdgeColor(edge)"
                    [attr.stroke-width]="getEdgeWidth(edge)"
                    [attr.stroke-dasharray]="edge.edgeType === 'TARGETED' ? '4 2' : 'none'"
                    [attr.marker-end]="getEdgeMarker(edge)"
                    class="graph-edge-line"
                  />
                </g>

                <!-- Nodes -->
                <g class="nodes-group">
                  <g
                    *ngFor="let node of visualNodes"
                    [attr.transform]="'translate(' + node.x + ',' + node.y + ')'"
                    (click)="selectNode(node)"
                    class="graph-node-group"
                    [class.selected]="selectedNode?.id === node.id"
                  >
                    <!-- Halo for High Risk -->
                    <circle
                      *ngIf="node.riskScore >= 70"
                      r="22"
                      fill="none"
                      stroke="#f43f5e"
                      stroke-width="2"
                      opacity="0.6"
                      filter="url(#neon-glow)"
                      class="pulsing-halo"
                    />

                    <!-- Main Node Circle -->
                    <circle
                      r="16"
                      [attr.fill]="getNodeBg(node.nodeType)"
                      [attr.stroke]="getNodeStroke(node)"
                      stroke-width="2"
                    />

                    <!-- Node Icon / Initial -->
                    <text
                      text-anchor="middle"
                      dy="4"
                      fill="#ffffff"
                      font-size="10"
                      font-weight="bold"
                      class="mono"
                    >
                      {{ getNodeInitial(node.nodeType) }}
                    </text>

                    <!-- Node Label -->
                    <text
                      text-anchor="middle"
                      dy="28"
                      fill="#cbd5e1"
                      font-size="10"
                      class="node-label-text mono"
                    >
                      {{ truncate(node.label, 16) }}
                    </text>
                  </g>
                </g>
              </svg>
            </div>
          </div>

          <!-- Inspector Side Drawer -->
          <div class="soc-card graph-inspector-card">
            <h3 class="panel-subtitle">ENTITY INSPECTOR</h3>

            <div *ngIf="selectedNode" class="selected-entity-details">
              <div class="entity-badge-row">
                <span class="type-chip mono" [ngClass]="selectedNode.nodeType.toLowerCase()">{{ selectedNode.nodeType }}</span>
                <span class="risk-badge" [ngClass]="getRiskClass(selectedNode.riskScore)">RISK {{ selectedNode.riskScore }}</span>
              </div>

              <div class="meta-field">
                <span class="field-name">Identifier:</span>
                <span class="field-val mono select-all">{{ selectedNode.id }}</span>
              </div>

              <div class="meta-field">
                <span class="field-name">Label:</span>
                <span class="field-val">{{ selectedNode.label }}</span>
              </div>

              <div class="meta-field" *ngIf="selectedNode.clusterId">
                <span class="field-name">Syndicate Ring:</span>
                <span class="field-val mono text-amber">{{ selectedNode.clusterId }}</span>
              </div>

              <div class="meta-field">
                <span class="field-name">Centrality Score:</span>
                <span class="field-val mono">{{ selectedNode.centralityScore }}</span>
              </div>

              <div class="blast-actions mt-4">
                <button class="btn btn-primary btn-sm w-100" (click)="loadBlastRadiusForSelected()">
                  Evaluate Blast Radius
                </button>
              </div>

              <!-- Quick Blast Radius Inline Summary -->
              <div *ngIf="selectedBlastRadius" class="blast-mini-report mt-3">
                <h4 class="mini-header">BLAST RADIUS SUMMARY</h4>
                <div class="stat-grid-mini">
                  <div class="stat-mini">
                    <span class="val mono">{{ selectedBlastRadius.totalReachableNodes }}</span>
                    <span class="lbl">Reachable Nodes</span>
                  </div>
                  <div class="stat-mini">
                    <span class="val mono text-crimson">\${{ selectedBlastRadius.estimatedFinancialExposureUsd | number:'1.2-2' }}</span>
                    <span class="lbl">Exposure USD</span>
                  </div>
                  <div class="stat-mini">
                    <span class="val mono text-amber">₹{{ selectedBlastRadius.estimatedFinancialExposureInr | number:'1.2-2' }}</span>
                    <span class="lbl">Exposure INR</span>
                  </div>
                  <div class="stat-mini">
                    <span class="val mono">{{ selectedBlastRadius.maxHopDepth }}</span>
                    <span class="lbl">Max Hops</span>
                  </div>
                </div>

                <div class="mt-2 text-xs text-muted" *ngIf="selectedBlastRadius.reachableAccounts.length > 0">
                  <span class="font-bold text-slate-300">Target Accounts: </span>
                  <span class="mono">{{ selectedBlastRadius.reachableAccounts.join(', ') }}</span>
                </div>
              </div>
            </div>

            <div *ngIf="!selectedNode" class="no-selection-state">
              <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" class="text-slate-500 mb-2">
                <circle cx="12" cy="12" r="10"></circle>
                <line x1="12" y1="8" x2="12" y2="12"></line>
                <line x1="12" y1="16" x2="12.01" y2="16"></line>
              </svg>
              <p class="text-muted text-xs">Select any node in the canvas to inspect its telemetry metadata, betweenness centrality, and blast radius reachability.</p>
            </div>
          </div>
        </div>
      </div>

      <!-- Tab 2: Syndicate Rings -->
      <div *ngIf="!loading && activeTab === 'syndicates'" class="tab-pane">
        <div class="syndicate-cards-grid">
          <div *ngFor="let cluster of syndicates" class="soc-card syndicate-card" [class.quarantined-border]="cluster.quarantined">
            <div class="syndicate-header">
              <div>
                <div class="cluster-id-row">
                  <span class="cluster-id mono">{{ cluster.id }}</span>
                  <span *ngIf="cluster.quarantined" class="quarantine-pill">QUARANTINED</span>
                </div>
                <h3 class="cluster-name">{{ cluster.name }}</h3>
              </div>
              <div class="cluster-risk">
                <span class="risk-circle mono" [ngClass]="getRiskClass(cluster.riskScore)">
                  {{ cluster.riskScore }}
                </span>
                <span class="risk-label">RISK</span>
              </div>
            </div>

            <div class="threat-vector-bar">
              <span class="vector-tag mono">{{ cluster.primaryThreatVector }}</span>
            </div>

            <div class="cluster-kpi-grid">
              <div class="kpi-cell">
                <span class="kpi-val mono">{{ cluster.nodeIds.length }}</span>
                <span class="kpi-lbl">Member Entities</span>
              </div>
              <div class="kpi-cell">
                <span class="kpi-val mono text-cyan">{{ cluster.distinctIps }}</span>
                <span class="kpi-lbl">Distinct IPs</span>
              </div>
              <div class="kpi-cell">
                <span class="kpi-val mono text-emerald">{{ cluster.distinctAccounts }}</span>
                <span class="kpi-lbl">Accounts</span>
              </div>
              <div class="kpi-cell">
                <span class="kpi-val mono text-amber">\${{ cluster.totalFinancialVolumeUsd | number:'1.2-2' }}</span>
                <span class="kpi-lbl">Volume (₹{{ cluster.totalFinancialVolumeInr | number:'1.2-2' }})</span>
              </div>
            </div>

            <!-- Member Node Chips -->
            <div class="member-chips-container">
              <span *ngFor="let m of cluster.nodeIds" class="member-chip mono">
                {{ m }}
              </span>
            </div>

            <!-- Action Footer -->
            <div class="syndicate-footer mt-4">
              <button
                class="btn btn-danger btn-sm"
                [disabled]="cluster.quarantined || actionLoading"
                (click)="quarantineRing(cluster.id)"
              >
                {{ cluster.quarantined ? 'Quarantine Active' : 'Quarantine Syndicate Ring' }}
              </button>
            </div>
          </div>
        </div>
      </div>

      <!-- Tab 3: Blast Radius Explorer -->
      <div *ngIf="!loading && activeTab === 'blast-radius'" class="tab-pane">
        <div class="soc-card p-4">
          <div class="selector-bar mb-4">
            <label class="text-xs text-muted font-bold mr-3">SELECT SEED ENTITY:</label>
            <select class="form-select mono" [(ngModel)]="seedNodeSelection" (change)="onSeedChange()">
              <option *ngFor="let n of topology?.nodes" [value]="n.id">
                [{{ n.nodeType }}] {{ n.label }} (Risk: {{ n.riskScore }})
              </option>
            </select>
          </div>

          <div *ngIf="selectedBlastRadius" class="blast-deep-report">
            <div class="kpi-banner-grid mb-4">
              <div class="kpi-banner">
                <span class="val mono">{{ selectedBlastRadius.totalReachableNodes }}</span>
                <span class="lbl">Reachable Nodes</span>
              </div>
              <div class="kpi-banner">
                <span class="val mono text-crimson">\${{ selectedBlastRadius.estimatedFinancialExposureUsd | number:'1.2-2' }}</span>
                <span class="lbl">Estimated Exposure USD</span>
              </div>
              <div class="kpi-banner">
                <span class="val mono text-amber">₹{{ selectedBlastRadius.estimatedFinancialExposureInr | number:'1.2-2' }}</span>
                <span class="lbl">Estimated Exposure INR</span>
              </div>
              <div class="kpi-banner">
                <span class="val mono text-cyan">{{ selectedBlastRadius.maxHopDepth }}</span>
                <span class="lbl">Max Traverse Hops</span>
              </div>
            </div>

            <div class="table-responsive">
              <h4 class="table-header-title">COMPROMISED & REACHABLE ENTITIES</h4>
              <table class="soc-table">
                <thead>
                  <tr>
                    <th>Entity Identifier</th>
                    <th>Relationship</th>
                    <th>Quarantine Priority</th>
                  </tr>
                </thead>
                <tbody>
                  <tr *ngFor="let ent of selectedBlastRadius.compromisedEntities">
                    <td class="mono text-cyan">{{ ent }}</td>
                    <td class="mono text-muted text-xs">REACHABLE_HOP</td>
                    <td>
                      <span class="badge badge-warning text-xs">FLAGGED_EXPOSURE</span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  `,
  styles: [`
    .soc-page-container {
      padding: var(--space-6, 24px);
      color: #e2e8f0;
      font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
    }
    .soc-header-row {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      margin-bottom: 24px;
      flex-wrap: wrap;
      gap: 16px;
    }
    .soc-title {
      font-size: 20px;
      font-weight: 700;
      color: #f8fafc;
      margin: 0 0 6px;
    }
    .soc-subtitle {
      font-size: 13px;
      color: #94a3b8;
      margin: 0;
      max-width: 700px;
    }
    .header-stat-pills {
      display: flex;
      gap: 12px;
    }
    .soc-stat-pill {
      display: flex;
      align-items: center;
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 8px 14px;
      gap: 10px;
    }
    .soc-stat-icon {
      width: 32px;
      height: 32px;
      border-radius: 6px;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .soc-stat-icon.cyan { background: rgba(6, 182, 212, 0.15); color: #06b6d4; }
    .soc-stat-icon.purple { background: rgba(168, 85, 247, 0.15); color: #a855f7; }
    .soc-stat-icon.crimson { background: rgba(244, 63, 94, 0.15); color: #f43f5e; }
    .soc-stat-icon.emerald { background: rgba(16, 185, 129, 0.15); color: #10b981; }
    .soc-stat-val {
      font-size: 16px;
      font-weight: 700;
      color: #f8fafc;
      font-family: monospace;
    }
    .soc-stat-sub {
      font-size: 11px;
      color: #94a3b8;
      display: block;
    }
    .soc-tabs-nav {
      display: flex;
      gap: 8px;
      border-bottom: 1px solid #334155;
      margin-bottom: 20px;
    }
    .soc-tab-btn {
      background: transparent;
      border: none;
      border-bottom: 2px solid transparent;
      color: #94a3b8;
      font-size: 13px;
      font-weight: 600;
      padding: 10px 16px;
      cursor: pointer;
      transition: all 0.2s ease;
    }
    .soc-tab-btn.active {
      color: #06b6d4;
      border-bottom-color: #06b6d4;
    }
    .soc-card {
      background: #111827;
      border: 1px solid #1f2937;
      border-radius: 8px;
      padding: 18px;
    }
    .graph-layout-grid {
      display: grid;
      grid-template-columns: 1fr 340px;
      gap: 16px;
    }
    .card-header-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
    }
    .card-badge {
      font-size: 10px;
      font-weight: 700;
      color: #06b6d4;
      background: rgba(6, 182, 212, 0.1);
      padding: 3px 8px;
      border-radius: 4px;
      border: 1px solid rgba(6, 182, 212, 0.3);
    }
    .legend-pills {
      display: flex;
      gap: 12px;
      font-size: 11px;
      color: #94a3b8;
    }
    .legend-pill { display: flex; align-items: center; gap: 4px; }
    .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
    .dot.ip { background: #06b6d4; }
    .dot.sub { background: #a855f7; }
    .dot.cust { background: #3b82f6; }
    .dot.acc { background: #10b981; }
    .dot.route { background: #94a3b8; }
    .svg-container {
      background: #0b0f17;
      border: 1px solid #1e293b;
      border-radius: 6px;
      overflow: hidden;
    }
    .graph-node-group {
      cursor: pointer;
      transition: transform 0.2s;
    }
    .graph-node-group:hover circle:first-child {
      filter: drop-shadow(0 0 8px rgba(6, 182, 212, 0.8));
    }
    .pulsing-halo {
      animation: pulse 2s infinite ease-in-out;
    }
    @keyframes pulse {
      0% { r: 18px; opacity: 0.8; }
      50% { r: 24px; opacity: 0.3; }
      100% { r: 18px; opacity: 0.8; }
    }
    .panel-subtitle {
      font-size: 12px;
      font-weight: 700;
      color: #94a3b8;
      letter-spacing: 0.05em;
      margin: 0 0 16px;
    }
    .type-chip {
      font-size: 10px;
      padding: 2px 8px;
      border-radius: 4px;
      font-weight: 700;
    }
    .type-chip.ip_address { background: rgba(6, 182, 212, 0.2); color: #06b6d4; }
    .type-chip.jwt_subject { background: rgba(168, 85, 247, 0.2); color: #a855f7; }
    .type-chip.customer_id { background: rgba(59, 130, 246, 0.2); color: #3b82f6; }
    .type-chip.account_id { background: rgba(16, 185, 129, 0.2); color: #10b981; }
    .type-chip.api_route { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; }
    .risk-badge {
      font-size: 10px;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 4px;
    }
    .risk-badge.high { background: rgba(244, 63, 94, 0.2); color: #f43f5e; }
    .risk-badge.med { background: rgba(245, 158, 11, 0.2); color: #f59e0b; }
    .risk-badge.low { background: rgba(16, 185, 129, 0.2); color: #10b981; }
    .entity-badge-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
    }
    .meta-field {
      margin-bottom: 8px;
      font-size: 12px;
    }
    .field-name { color: #64748b; margin-right: 6px; }
    .field-val { color: #e2e8f0; }
    .stat-grid-mini {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
      margin-top: 10px;
    }
    .stat-mini {
      background: #0f172a;
      padding: 8px;
      border-radius: 4px;
      border: 1px solid #1e293b;
    }
    .stat-mini .val { font-size: 14px; font-weight: 700; display: block; }
    .stat-mini .lbl { font-size: 10px; color: #64748b; }
    .mini-header {
      font-size: 11px;
      font-weight: 700;
      color: #94a3b8;
      margin: 12px 0 6px;
    }
    .syndicate-cards-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(380px, 1fr));
      gap: 16px;
    }
    .syndicate-card {
      border: 1px solid #273548;
      transition: all 0.2s;
    }
    .syndicate-card.quarantined-border {
      border-color: #10b981;
      background: rgba(16, 185, 129, 0.03);
    }
    .syndicate-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      margin-bottom: 12px;
    }
    .cluster-id { font-size: 13px; font-weight: 700; color: #06b6d4; }
    .cluster-name { font-size: 14px; font-weight: 600; color: #f8fafc; margin: 4px 0 0; }
    .risk-circle {
      width: 38px;
      height: 38px;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
      font-size: 13px;
    }
    .risk-circle.high { background: rgba(244, 63, 94, 0.15); color: #f43f5e; border: 2px solid #f43f5e; }
    .risk-circle.med { background: rgba(245, 158, 11, 0.15); color: #f59e0b; border: 2px solid #f59e0b; }
    .risk-circle.low { background: rgba(16, 185, 129, 0.15); color: #10b981; border: 2px solid #10b981; }
    .risk-label { font-size: 9px; color: #64748b; text-align: center; display: block; margin-top: 2px; }
    .threat-vector-bar { margin-bottom: 14px; }
    .vector-tag {
      font-size: 11px;
      font-weight: 700;
      color: #f43f5e;
      background: rgba(244, 63, 94, 0.1);
      padding: 3px 8px;
      border-radius: 4px;
      border: 1px solid rgba(244, 63, 94, 0.25);
    }
    .cluster-kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 8px;
      margin-bottom: 14px;
    }
    .kpi-cell {
      background: #0f172a;
      padding: 8px;
      border-radius: 6px;
      border: 1px solid #1e293b;
      text-align: center;
    }
    .kpi-val { font-size: 14px; font-weight: 700; display: block; }
    .kpi-lbl { font-size: 9px; color: #64748b; display: block; margin-top: 2px; }
    .member-chips-container {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      max-height: 80px;
      overflow-y: auto;
    }
    .member-chip {
      font-size: 10px;
      background: #1e293b;
      color: #94a3b8;
      padding: 2px 6px;
      border-radius: 3px;
      border: 1px solid #334155;
    }
    .quarantine-pill {
      font-size: 10px;
      font-weight: 700;
      color: #10b981;
      background: rgba(16, 185, 129, 0.15);
      padding: 2px 6px;
      border-radius: 4px;
      margin-left: 8px;
      border: 1px solid #10b981;
    }
    .kpi-banner-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 16px;
    }
    .kpi-banner {
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 6px;
      padding: 16px;
      text-align: center;
    }
    .kpi-banner .val { font-size: 24px; font-weight: 700; display: block; }
    .kpi-banner .lbl { font-size: 11px; color: #64748b; margin-top: 4px; display: block; }
    .table-header-title { font-size: 13px; font-weight: 700; color: #cbd5e1; margin-bottom: 12px; }
    .btn {
      padding: 6px 14px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      border: none;
      transition: all 0.2s;
    }
    .btn-primary { background: #06b6d4; color: #0f172a; }
    .btn-primary:hover { background: #0891b2; }
    .btn-danger { background: #f43f5e; color: #ffffff; }
    .btn-danger:hover { background: #e11d48; }
    .btn-danger:disabled { background: #475569; cursor: not-allowed; }
    .btn-secondary { background: #334155; color: #f8fafc; }
    .btn-sm { font-size: 11px; padding: 4px 10px; }
    .w-100 { width: 100%; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .text-cyan { color: #06b6d4; }
    .text-amber { color: #f59e0b; }
    .text-crimson { color: #f43f5e; }
    .text-emerald { color: #10b981; }
    .text-muted { color: #64748b; }
    .text-xs { font-size: 11px; }
    .mt-3 { margin-top: 12px; }
    .mt-4 { margin-top: 16px; }
    .mb-4 { margin-bottom: 16px; }
    .mr-3 { margin-right: 12px; }
    .form-select {
      background: #1e293b;
      color: #f8fafc;
      border: 1px solid #334155;
      border-radius: 6px;
      padding: 6px 12px;
      font-size: 12px;
    }
    .soc-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
    }
    .soc-table th {
      text-align: left;
      padding: 8px 12px;
      border-bottom: 1px solid #334155;
      color: #64748b;
      font-size: 11px;
    }
    .soc-table td {
      padding: 8px 12px;
      border-bottom: 1px solid #1e293b;
    }
    .badge-warning {
      background: rgba(245, 158, 11, 0.15);
      color: #f59e0b;
      padding: 2px 6px;
      border-radius: 4px;
    }
  `]
})
export class ThreatGraphComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  activeTab: 'topology' | 'syndicates' | 'blast-radius' = 'topology';
  loading = false;
  actionLoading = false;
  error: ProblemDetail | null = null;

  topology: SecurityGraphTopology | null = null;
  syndicates: SyndicateCluster[] = [];
  visualNodes: VisualNode[] = [];

  selectedNode: GraphNode | null = null;
  selectedBlastRadius: BlastRadiusReport | null = null;
  seedNodeSelection = '';

  ngOnInit(): void {
    this.loadGraphData();
  }

  loadGraphData(): void {
    this.loading = true;
    this.error = null;

    this.api.getGraphTopology().subscribe({
      next: (topo) => {
        this.topology = topo;
        this.computeVisualLayout(topo.nodes);
        if (topo.nodes.length > 0) {
          this.seedNodeSelection = topo.nodes[0].id;
        }
        this.loadSyndicates();
      },
      error: (err) => {
        this.error = err;
        this.loading = false;
      }
    });
  }

  loadSyndicates(): void {
    this.api.getSyndicates().subscribe({
      next: (list) => {
        this.syndicates = list;
        this.loading = false;
      },
      error: (err) => {
        this.error = err;
        this.loading = false;
      }
    });
  }

  get quarantinedCount(): number {
    return this.syndicates.filter(s => s.quarantined).length;
  }

  private computeVisualLayout(nodes: GraphNode[]): void {
    const total = nodes.length;
    if (total === 0) {
      this.visualNodes = [];
      return;
    }

    const centerX = 450;
    const centerY = 260;
    const radiusX = 360;
    const radiusY = 200;

    this.visualNodes = nodes.map((node, i) => {
      const angle = (2 * Math.PI * i) / total;
      // Add slight jitter based on node type to group naturally
      let rOffset = 0;
      if (node.nodeType === 'IP_ADDRESS') rOffset = 20;
      if (node.nodeType === 'ACCOUNT_ID') rOffset = -30;
      if (node.nodeType === 'CUSTOMER_ID') rOffset = -10;

      const x = Math.round(centerX + (radiusX + rOffset) * Math.cos(angle));
      const y = Math.round(centerY + (radiusY + rOffset) * Math.sin(angle));

      return {
        ...node,
        x: Math.max(50, Math.min(850, x)),
        y: Math.max(40, Math.min(480, y))
      };
    });
  }

  getNodeX(nodeId: string): number {
    const n = this.visualNodes.find(v => v.id === nodeId);
    return n ? n.x : 450;
  }

  getNodeY(nodeId: string): number {
    const n = this.visualNodes.find(v => v.id === nodeId);
    return n ? n.y : 260;
  }

  getNodeBg(type: string): string {
    switch (type) {
      case 'IP_ADDRESS': return '#06b6d4';
      case 'JWT_SUBJECT': return '#a855f7';
      case 'CUSTOMER_ID': return '#3b82f6';
      case 'ACCOUNT_ID': return '#10b981';
      default: return '#64748b';
    }
  }

  getNodeStroke(node: GraphNode): string {
    if (this.selectedNode?.id === node.id) return '#ffffff';
    if (node.riskScore >= 70) return '#f43f5e';
    return 'rgba(255,255,255,0.4)';
  }

  getNodeInitial(type: string): string {
    switch (type) {
      case 'IP_ADDRESS': return 'IP';
      case 'JWT_SUBJECT': return 'U';
      case 'CUSTOMER_ID': return 'C';
      case 'ACCOUNT_ID': return 'A';
      case 'API_ROUTE': return 'R';
      default: return 'N';
    }
  }

  getEdgeColor(edge: GraphEdge): string {
    switch (edge.edgeType) {
      case 'TARGETED': return '#f43f5e';
      case 'TRANSFERRED_TO': return '#10b981';
      case 'AUTHED_FROM': return '#a855f7';
      default: return '#334155';
    }
  }

  getEdgeMarker(edge: GraphEdge): string {
    if (edge.edgeType === 'TARGETED') return 'url(#arrow-crimson)';
    if (edge.edgeType === 'TRANSFERRED_TO') return 'url(#arrow-emerald)';
    return 'url(#arrow)';
  }

  getEdgeWidth(edge: GraphEdge): number {
    return Math.min(4, Math.max(1, edge.weight * 0.7));
  }

  selectNode(node: GraphNode): void {
    this.selectedNode = node;
    this.seedNodeSelection = node.id;
    this.loadBlastRadiusForSelected();
  }

  loadBlastRadiusForSelected(): void {
    if (!this.selectedNode) return;
    this.api.getBlastRadius(this.selectedNode.id, 3).subscribe({
      next: (report) => {
        this.selectedBlastRadius = report;
      },
      error: () => {}
    });
  }

  onSeedChange(): void {
    if (!this.seedNodeSelection) return;
    const found = this.topology?.nodes.find(n => n.id === this.seedNodeSelection);
    if (found) {
      this.selectedNode = found;
      this.loadBlastRadiusForSelected();
    }
  }

  quarantineRing(clusterId: string): void {
    this.actionLoading = true;
    this.api.quarantineSyndicate(clusterId).subscribe({
      next: () => {
        const found = this.syndicates.find(s => s.id === clusterId);
        if (found) found.quarantined = true;
        this.actionLoading = false;
      },
      error: (err) => {
        this.error = err;
        this.actionLoading = false;
      }
    });
  }

  getRiskClass(risk: number): string {
    if (risk >= 70) return 'high';
    if (risk >= 40) return 'med';
    return 'low';
  }

  truncate(str: string, maxLen: number): string {
    if (!str) return '';
    return str.length > maxLen ? str.substring(0, maxLen - 1) + '…' : str;
  }
}
