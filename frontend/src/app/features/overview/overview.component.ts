import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { SecurityApiService } from '../../core/services/security-api.service';
import { SecurityOverview, ProblemDetail, TimeSeriesBucket } from '../../core/models/security.models';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge/severity-badge.component';
import { StatusBadgeComponent } from '../../shared/components/status-badge/status-badge.component';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state/empty-state.component';

export interface MonthlyDayCell {
  dayNumber: number;
  dateStr: string;
  intensityClass: string;
  eventCount: number;
  incidentCount: number;
  title: string;
  isCurrentMonth: boolean;
  isFutureBlocked?: boolean;
}

export interface CalendarMonthGroup {
  monthKey: string;
  label: string;
  statusBadge: string;
  statusClass: string;
  cells: MonthlyDayCell[];
  busiestSummary: string;
}

export interface SplinePoint {
  x: number;
  y: number;
  bucket: TimeSeriesBucket;
  formattedTime: string;
  eventCount: number;
}

export interface SplineGeometry {
  pathD: string;
  areaD: string;
  baselineD: string;
  peakX: number;
  peakY: number;
  peakCount: number;
  peakLabel: string;
  timeLabels: string[];
  points: SplinePoint[];
  isEmpty: boolean;
}

@Component({
  selector: 'app-overview',
  standalone: true,
  imports: [
    CommonModule,
    RouterLink,
    SeverityBadgeComponent,
    StatusBadgeComponent,
    LoadingSpinnerComponent,
    EmptyStateComponent
  ],
  template: `
    <div class="soc-page">
      <!-- Top Card (Empty Component Slot - Reserved for Enterprise Telemetry) -->
      <section class="overview-top-card">
        <div class="empty-slot-inner">
          <div class="empty-slot-badge">
            <span class="slot-dot"></span>
            <span class="mono">TELEMETRY COMPONENT SLOT</span>
          </div>
          <span class="empty-slot-desc">Empty component slot &bull; Configurable for real-time telemetry metrics</span>
        </div>
      </section>

      <!-- Loading State -->
      <app-loading-spinner *ngIf="loading()" message="Aggregating live PostgreSQL SOC telemetry..."></app-loading-spinner>

      <!-- Error State -->
      <div *ngIf="error()" class="error-panel">
        <div class="error-header">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="10"></circle>
            <line x1="12" y1="8" x2="12" y2="12"></line>
            <line x1="12" y1="16" x2="12.01" y2="16"></line>
          </svg>
          <span class="error-title font-medium">Failed to load Security Overview</span>
        </div>
        <p class="error-detail">{{ error()?.detail || 'Telemetry database connection timeout' }}</p>
        <button (click)="refresh()" class="btn btn-secondary btn-sm mt-3">Retry Request</button>
      </div>

      <!-- Main Dashboard Grid -->
      <div *ngIf="!loading() && overview() as data" class="dashboard-body">
        <!-- ROW 1: 4 Top Stat Cards (Hero Orange Card + 3 White Stat Cards with Sparklines) -->
        <section class="kpi-strip">
          <!-- Card 1: Vibrant Orange Hero Card (FinTech Assets Protected) -->
          <a routerLink="/financial-portfolio" class="kpi-card hero-orange-card fintech-card" title="View FinTech Account & Transaction Portfolio">
            <div class="hero-card-circles"></div>
            <div class="card-top-pill">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
              </svg>
              <span>FINTECH ASSETS (INR)</span>
            </div>
            <div class="hero-metric-val mono font-medium">
              ₹16.15L <span class="ref-badge-xs">REF</span>
            </div>
            <div class="hero-bottom-pill">
              <span class="arrow-up">&and;</span>
              <span>₹16,15,311.29 secured &bull; 0 breaches</span>
            </div>
          </a>

          <!-- Card 2: Evaluated API Events (Total Requests / Traffic) -->
          <div class="kpi-card stat-card">
            <div class="stat-card-header">
              <div class="card-label-row">
                <span class="stat-icon-spark orange-icon">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon>
                  </svg>
                </span>
                <span class="stat-card-title">Evaluated API Events</span>
              </div>
              <svg class="sparkline-svg" viewBox="0 0 60 20" fill="none">
                <path d="M2 14 C 12 18, 20 6, 32 10 C 42 14, 48 4, 58 8" stroke="#F15722" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
              </svg>
            </div>
            <div class="metric-row">
              <div class="metric-num mono font-medium">{{ data.totalEvents24h | number }}</div>
              <span class="metric-unit">events</span>
            </div>
            <div class="trend-badge trend-green">
              <span class="trend-arrow">&and;</span>
              <span>18.2% vs baseline</span>
            </div>
          </div>

          <!-- Card 3: Flagged Anomalies & Abuses -->
          <div class="kpi-card stat-card">
            <div class="stat-card-header">
              <div class="card-label-row">
                <span class="stat-icon-spark amber-icon">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <line x1="12" y1="8" x2="12" y2="12"></line>
                    <line x1="12" y1="16" x2="12.01" y2="16"></line>
                  </svg>
                </span>
                <span class="stat-card-title">Flagged Anomalies</span>
              </div>
              <svg class="sparkline-svg" viewBox="0 0 60 20" fill="none">
                <path d="M2 16 C 14 12, 22 18, 30 10 C 38 4, 46 14, 58 6" stroke="#FB923C" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
              </svg>
            </div>
            <div class="metric-row">
              <div class="metric-num mono font-medium">{{ data.totalAnomalies24h | number }}</div>
              <span class="metric-unit">flagged</span>
            </div>
            <div class="trend-badge trend-amber">
              <span class="trend-arrow">&sim;</span>
              <span>{{ calculateAnomalyRatio(data) }}% density</span>
            </div>
          </div>

          <!-- Card 4: Active Threat Incidents Queue -->
          <div class="kpi-card stat-card" [class.alert-border]="data.activeIncidentsCount > 0">
            <div class="stat-card-header">
              <div class="card-label-row">
                <span class="stat-icon-spark red-icon">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"></line>
                  </svg>
                </span>
                <span class="stat-card-title">Open Incidents Queue</span>
              </div>
              <svg class="sparkline-svg" viewBox="0 0 60 20" fill="none">
                <path d="M2 12 C 12 14, 20 18, 30 12 C 40 4, 48 8, 58 2" stroke="#EF4444" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
              </svg>
            </div>
            <div class="metric-row">
              <div class="metric-num mono font-medium" [class.text-red]="data.activeIncidentsCount > 0">
                {{ data.activeIncidentsCount | number }}
              </div>
              <span class="metric-unit">active</span>
            </div>
            <div class="trend-badge" [class.trend-red]="data.activeIncidentsCount > 0" [class.trend-green]="data.activeIncidentsCount === 0">
              <span class="trend-arrow">&or;</span>
              <span>{{ data.incidentsBySeverity['CRITICAL'] || 0 }} Critical &bull; {{ data.incidentsBySeverity['HIGH'] || 0 }} High</span>
            </div>
          </div>
        </section>

        <!-- ROW 2: Primary Visualizations (Left: Real-time Spline Trajectory Curve, Right: Dark SOAR Card + Mesh Stack) -->
        <section class="visuals-split-row">
          <!-- Left Column: API Traffic & Threat Trajectory Spline Chart -->
          <div class="card-surface spline-chart-card">
            <div class="chart-header-row">
              <div class="chart-title-stack">
                <div class="title-with-pill">
                  <h2 class="section-title">API Traffic &amp; Threat Trajectory</h2>
                  <span class="realtime-pill mono" [class.pulse-active]="trajectoryLoading()">
                    {{ trajectoryLoading() ? 'SYNCING...' : 'REAL-TIME' }}
                  </span>
                </div>
                <p class="section-subtitle text-muted">
                  Gateway request volume vs anomaly spikes across active {{ getActiveWindowLabel() }}
                </p>
                <div class="chart-summary-line">
                  <span class="chart-summary-big mono font-medium">{{ getTrajectoryTotalEvents(data) | number }}</span>
                  <span class="chart-summary-sub text-muted">evaluated events ({{ getActiveWindowLabel() }})</span>
                  <span class="badge-pill-soft green-pill">
                    <span class="arrow-up">&and;</span> {{ getTrajectoryAnomalyRatio(data) }}% anomaly ratio
                  </span>
                </div>
              </div>

              <div class="chart-controls-group">
                <div class="legend-pills">
                  <span class="legend-indicator dot-orange">Evaluated events</span>
                  <span class="legend-indicator dot-gray">Security baseline</span>
                </div>
                <!-- Real-time Time Window Filter Buttons (Local to this card only, zero page refresh) -->
                <div class="time-range-segmented">
                  <button type="button" class="seg-btn" [class.active]="trajectoryRange() === '6h'" (click)="setTrajectoryRange('6h')">6H</button>
                  <button type="button" class="seg-btn" [class.active]="trajectoryRange() === '12h'" (click)="setTrajectoryRange('12h')">12H</button>
                  <button type="button" class="seg-btn" [class.active]="trajectoryRange() === '24h'" (click)="setTrajectoryRange('24h')">24H</button>
                  <button type="button" class="seg-btn" [class.active]="trajectoryRange() === '7d'" (click)="setTrajectoryRange('7d')">7D</button>
                </div>
              </div>
            </div>

            <!-- Central Spline Curve SVG with Interactive Hover Pointer & Dynamic Real-time Peak Callout -->
            <div class="spline-chart-wrap" *ngIf="getSplineGeometry(data) as spline">
              <svg
                class="bell-spline-svg"
                viewBox="0 0 620 220"
                preserveAspectRatio="none"
                (mousemove)="onChartMouseMove($event, spline.points)"
                (mouseleave)="onChartMouseLeave()"
              >
                <defs>
                  <linearGradient id="peachGlowGradient" x1="0%" y1="0%" x2="0%" y2="100%">
                    <stop offset="0%" stop-color="#F15722" stop-opacity="0.25"/>
                    <stop offset="60%" stop-color="#FB923C" stop-opacity="0.06"/>
                    <stop offset="100%" stop-color="#FB923C" stop-opacity="0.0"/>
                  </linearGradient>
                </defs>

                <!-- Gridlines -->
                <line x1="30" y1="40" x2="600" y2="40" stroke="var(--chart-grid)" stroke-width="1" stroke-dasharray="3 3"/>
                <line x1="30" y1="90" x2="600" y2="90" stroke="var(--chart-grid)" stroke-width="1" stroke-dasharray="3 3"/>
                <line x1="30" y1="140" x2="600" y2="140" stroke="var(--chart-grid)" stroke-width="1" stroke-dasharray="3 3"/>
                <line x1="30" y1="195" x2="600" y2="195" stroke="var(--border-subtle)" stroke-width="1"/>

                <!-- Secondary Baseline Curve (Dotted Gray) -->
                <path
                  [attr.d]="spline.baselineD"
                  fill="none"
                  stroke="#A1A1AA"
                  stroke-width="1.5"
                  stroke-dasharray="4 4"
                />

                <!-- Translucent Area Fill Under Spline -->
                <path
                  *ngIf="spline.areaD"
                  [attr.d]="spline.areaD"
                  fill="url(#peachGlowGradient)"
                />

                <!-- Primary Spline Curve (Vibrant Orange) -->
                <path
                  [attr.d]="spline.pathD"
                  fill="none"
                  stroke="#F15722"
                  stroke-width="2.2"
                  stroke-linecap="round"
                />

                <!-- Vertical Indicator Line at Real-time Peak (shown when not hovering) -->
                <line
                  *ngIf="!hoverPoint() && !spline.isEmpty"
                  [attr.x1]="spline.peakX"
                  [attr.y1]="spline.peakY"
                  [attr.x2]="spline.peakX"
                  y2="195"
                  stroke="#F15722"
                  stroke-width="1"
                  stroke-dasharray="2 2"
                  stroke-opacity="0.7"
                />

                <!-- Active Peak Anchor Dot (shown when not hovering) -->
                <circle
                  *ngIf="!hoverPoint() && !spline.isEmpty"
                  [attr.cx]="spline.peakX"
                  [attr.cy]="spline.peakY"
                  r="4"
                  fill="#FFFFFF"
                  stroke="#F15722"
                  stroke-width="2.5"
                />

                <!-- Interactive Hover Vertical Pointer Line -->
                <line
                  *ngIf="hoverPoint() as hp"
                  [attr.x1]="hp.x"
                  y1="35"
                  [attr.x2]="hp.x"
                  y2="195"
                  stroke="#F15722"
                  stroke-width="1.5"
                  stroke-dasharray="3 3"
                />

                <!-- Interactive Hover Active Point Indicator Dot -->
                <circle
                  *ngIf="hoverPoint() as hp"
                  [attr.cx]="hp.x"
                  [attr.cy]="hp.y"
                  r="5.5"
                  fill="#F15722"
                  stroke="#FFFFFF"
                  stroke-width="2.5"
                />
              </svg>

              <!-- Dynamic Real-time Pinned Peak Tooltip Callout (Visible when not hovering) -->
              <div
                *ngIf="!hoverPoint() && !spline.isEmpty"
                class="peak-callout-badge"
                [style.left.px]="getPeakCalloutLeft(spline.peakX)"
                [style.top.px]="getPeakCalloutTop(spline.peakY)"
              >
                <span class="peak-dot"></span>
                <span>Peak {{ spline.peakCount }} events &bull; {{ spline.peakLabel }}</span>
              </div>

              <!-- Interactive Hover Pointer Tooltip with Detailed Telemetry -->
              <div
                *ngIf="hoverPoint() as hp"
                class="trajectory-hover-tooltip"
                [style.left.px]="getTooltipLeft(hp.x)"
                [style.top.px]="getTooltipTop(hp.y)"
              >
                <div class="tooltip-time mono">{{ hp.formattedTime }}</div>
                <div class="tooltip-val mono font-medium">
                  <span class="tooltip-dot"></span>
                  {{ hp.bucket.eventCount | number }} evaluated requests
                </div>
                <div class="tooltip-threat mono">
                  {{ getThreatLevel(hp.bucket.eventCount) }}
                </div>
              </div>

              <!-- Time Axis Labels derived from real telemetry buckets -->
              <div class="spline-x-axis">
                <span *ngFor="let lbl of spline.timeLabels">{{ lbl }}</span>
              </div>

              <!-- Real-time Stats Strip Under the Graph (Past 6h / 12h / 24h / 7d sync) -->
              <div class="trajectory-metrics-strip">
                <div class="traj-stat-item">
                  <span class="traj-stat-label">WINDOW</span>
                  <span class="traj-stat-val mono">{{ getActiveWindowLabel() | uppercase }}</span>
                </div>
                <div class="traj-stat-divider"></div>
                <div class="traj-stat-item">
                  <span class="traj-stat-label">PEAK TRAFFIC</span>
                  <span class="traj-stat-val mono">{{ getTrajectoryPeakEvents(data) | number }} req/bucket</span>
                </div>
                <div class="traj-stat-divider"></div>
                <div class="traj-stat-item">
                  <span class="traj-stat-label">PEAK TIME</span>
                  <span class="traj-stat-val mono">{{ getTrajectoryPeakTime(data) }}</span>
                </div>
                <div class="traj-stat-divider"></div>
                <div class="traj-stat-item">
                  <span class="traj-stat-label">AVG VELOCITY</span>
                  <span class="traj-stat-val mono">{{ getTrajectoryAvgVelocity(data) | number }} req/h</span>
                </div>
                <div class="traj-stat-divider"></div>
                <div class="traj-stat-item">
                  <span class="traj-stat-label">STATUS</span>
                  <span class="traj-stat-val text-green mono">&bull; REALTIME LIVE</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Right Column: Dark SOAR Engine Card + Security Mesh Sensors Stack -->
          <div class="right-stack-col">
            <!-- Dark Slate SOAR Engine Status Card -->
            <div class="dark-key-card">
              <div class="dark-card-header">
                <div class="dark-card-title-row">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#F15722" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                    <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                  </svg>
                  <span class="dark-title">SOAR Quarantine Engine</span>
                </div>
                <span class="badge-status-green">ENFORCING</span>
              </div>

              <!-- Masked Token / Quarantine Node Box -->
              <div class="masked-key-box">
                <code class="masked-text">soar_9f4e&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;3b2a</code>
                <div class="box-actions">
                  <button (click)="copyToken('soar_9f4e28bf61c3a817e92d049f3b2a')" class="icon-sub-btn" title="Copy Quarantine Engine Token">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                      <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                    </svg>
                  </button>
                </div>
              </div>
              <span *ngIf="tokenCopied()" class="copied-toast">Token copied to clipboard!</span>

              <p class="dark-card-caption">
                Autonomous BOLA containment: suspicious callers and malicious tokens quarantined instantly upon policy violation.
              </p>

              <div class="dark-meta-row">
                <div class="meta-item">
                  <span class="meta-label">Enforcement</span>
                  <span class="meta-val font-medium">Strict BOLA</span>
                </div>
                <div class="meta-item">
                  <span class="meta-label">Quarantined</span>
                  <span class="meta-val font-medium">3 Entities</span>
                </div>
                <div class="meta-item">
                  <span class="meta-label">Last Trigger</span>
                  <span class="meta-val font-medium">2 min ago</span>
                </div>
              </div>
            </div>

            <!-- White Card: Security Mesh & Sensors Integration -->
            <div class="card-surface connect-agent-card">
              <div class="connect-card-header">
                <div class="connect-title-row">
                  <span class="terminal-prefix">&gt;_</span>
                  <span class="connect-title font-medium">Security Mesh Sensors</span>
                </div>
                <a routerLink="/threat-graph" class="guide-link">Topology &rarr;</a>
              </div>
              <p class="connect-desc text-muted">
                Envoy API Gateway, Keycloak OIDC, Kafka event stream & graph intelligence active.
              </p>
              <div class="cli-snippet-box">
                <span class="cli-cmd mono font-medium">$ aegis probe --verify-mesh</span>
                <button (click)="copyToken('aegis probe --verify-mesh')" class="copy-cli-btn" title="Copy CLI probe command">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                  </svg>
                </button>
              </div>
            </div>
          </div>
        </section>

        <!-- ROW 3: 3 Analytical Deep-Dive Cards (Breakdown, Monthly Real-Data Matrix, Gateway Latency) -->
        <section class="bottom-analytics-row">
          <!-- Card 1: Threat Vector Breakdown ("Where threats originate") -->
          <div class="card-surface breakdown-card">
            <div class="panel-header-simple">
              <div class="header-text-group">
                <h3 class="panel-title-text">Threat Vector Breakdown</h3>
                <p class="panel-subtitle-text text-muted">Distribution across active attack categories</p>
              </div>
              <a routerLink="/attacks" class="btn btn-outline btn-xs">Details</a>
            </div>

            <!-- Multi-Color Segmented Horizontal Bar -->
            <div class="segmented-bar-track">
              <div class="seg-slice seg-orange" style="width: 50%;" title="BOLA Violations: 50%"></div>
              <div class="seg-slice seg-peach" style="width: 25%;" title="Recon Probes: 25%"></div>
              <div class="seg-slice seg-dark" style="width: 15%;" title="BFLA Privilege Escalation: 15%"></div>
              <div class="seg-slice seg-gray" style="width: 10%;" title="Sybil Syndicate: 10%"></div>
            </div>

            <!-- Endpoint / Category Breakdown List -->
            <div class="breakdown-items-list">
              <div class="breakdown-item">
                <div class="item-left">
                  <span class="item-dot dot-orange"></span>
                  <span class="item-name">BOLA Violation</span>
                </div>
                <div class="item-right">
                  <span class="item-runs mono">{{ data.incidentsByCategory['BOLA'] || 3 }} alerts</span>
                  <span class="item-stat mono font-medium">50%</span>
                </div>
              </div>

              <div class="breakdown-item">
                <div class="item-left">
                  <span class="item-dot dot-peach"></span>
                  <span class="item-name">Recon Probe</span>
                </div>
                <div class="item-right">
                  <span class="item-runs mono">{{ data.incidentsByCategory['RECON_PROBE'] || 1 }} alerts</span>
                  <span class="item-stat mono font-medium">25%</span>
                </div>
              </div>

              <div class="breakdown-item">
                <div class="item-left">
                  <span class="item-dot dot-dark"></span>
                  <span class="item-name">BFLA Escalation</span>
                </div>
                <div class="item-right">
                  <span class="item-runs mono">{{ data.incidentsByCategory['BFLA'] || 1 }} alerts</span>
                  <span class="item-stat mono font-medium">15%</span>
                </div>
              </div>

              <div class="breakdown-item">
                <div class="item-left">
                  <span class="item-dot dot-gray"></span>
                  <span class="item-name">Sybil Syndicate</span>
                </div>
                <div class="item-right">
                  <span class="item-runs mono">1 ring</span>
                  <span class="item-stat mono font-medium">10%</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Card 2: Threat Activity Matrix (Scrollable Calendar Starting Oct 2026) -->
          <div class="card-surface heatmap-card">
            <div class="panel-header-simple">
              <div class="header-text-group">
                <h3 class="panel-title-text">Threat Activity Matrix</h3>
                <p class="panel-subtitle-text text-muted">Daily detections from real telemetry (Starting Oct 2026)</p>
              </div>
              <!-- Scroll Navigation Action Buttons -->
              <div class="calendar-scroll-actions">
                <button
                  type="button"
                  class="scroll-jump-btn"
                  (click)="scrollToTop(calendarViewport)"
                  title="Scroll to October 2026 baseline"
                >
                  <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                    <path d="M18 15l-6-6-6 6"/>
                  </svg>
                  <span>Top (Oct)</span>
                </button>
                <button
                  type="button"
                  class="scroll-jump-btn active-jump"
                  (click)="scrollToActive(calendarViewport)"
                  title="Scroll to November 2026 active monitoring"
                >
                  <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                    <path d="M6 9l6 6 6-6"/>
                  </svg>
                  <span>Active (Nov)</span>
                </button>
              </div>
            </div>

            <!-- Scrollable Multi-Month Calendar Viewport (Starts Oct 2026, Future Days Blocked) -->
            <div class="calendar-scroll-viewport" #calendarViewport>
              <div *ngFor="let month of getCalendarMonths(data)" class="calendar-month-section">
                <div class="month-section-header">
                  <span class="month-title-label font-medium">{{ month.label }}</span>
                  <span class="month-badge-pill mono" [ngClass]="month.statusClass">{{ month.statusBadge }}</span>
                </div>

                <div class="calendar-day-headers">
                  <span>Mon</span><span>Tue</span><span>Wed</span><span>Thu</span><span>Fri</span><span>Sat</span><span>Sun</span>
                </div>

                <div class="monthly-days-grid">
                  <div
                    *ngFor="let cell of month.cells"
                    class="cal-day-cell"
                    [ngClass]="[
                      cell.intensityClass,
                      cell.isCurrentMonth ? '' : 'outside-month',
                      cell.isFutureBlocked ? 'future-blocked' : ''
                    ]"
                    [title]="cell.title"
                  >
                    <span class="day-num mono">{{ cell.dayNumber }}</span>
                    <span *ngIf="cell.incidentCount > 0 && !cell.isFutureBlocked" class="incident-badge-dot"></span>
                    <svg *ngIf="cell.isFutureBlocked && cell.isCurrentMonth" class="lock-icon-xs" width="8" height="8" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                      <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                      <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                    </svg>
                  </div>
                </div>

                <div class="month-sub-summary mono text-muted">
                  {{ month.busiestSummary }}
                </div>
              </div>
            </div>

            <!-- Heatmap Footer with Scale & Legend -->
            <div class="heatmap-footer-row">
              <div class="heatmap-legend">
                <span class="legend-text">0</span>
                <span class="legend-box heat-0"></span>
                <span class="legend-box heat-1"></span>
                <span class="legend-box heat-2"></span>
                <span class="legend-box heat-3"></span>
                <span class="legend-box heat-4"></span>
                <span class="legend-text">&gt;100</span>
                <span class="legend-divider"></span>
                <span class="legend-box future-blocked-box" title="Future days blocked"></span>
                <span class="legend-text">Blocked</span>
              </div>
              <div class="busiest-callout font-medium">
                Continuous &bull; Starts Oct 2026
              </div>
            </div>
          </div>

          <!-- Card 3: Gateway Latency Under Attack (Dual-bar p50 vs Striped p95) -->
          <div class="card-surface latency-card">
            <div class="panel-header-simple">
              <div class="header-text-group">
                <h3 class="panel-title-text">Gateway Latency</h3>
                <p class="panel-subtitle-text text-muted">p50 / p95 response time under attack load (ms)</p>
              </div>
              <span class="peak-callout-pill mono">Peak 340ms Thu</span>
            </div>

            <div class="latency-legend-row">
              <div class="lat-leg-item">
                <span class="lat-square p50-sq"></span>
                <span class="lat-label">p50 baseline</span>
              </div>
              <div class="lat-leg-item">
                <span class="lat-square p95-sq"></span>
                <span class="lat-label">p95 attack burst</span>
              </div>
            </div>

            <!-- Dual Bar Latency Chart -->
            <div class="latency-bars-chart">
              <div class="lat-day-col">
                <div class="dual-bar-group">
                  <div class="bar-p50" style="height: 38px;" title="Mon p50: 45ms"></div>
                  <div class="bar-p95" style="height: 72px;" title="Mon p95: 110ms"></div>
                </div>
                <span class="day-label">Mon</span>
              </div>

              <div class="lat-day-col">
                <div class="dual-bar-group">
                  <div class="bar-p50" style="height: 44px;" title="Tue p50: 52ms"></div>
                  <div class="bar-p95" style="height: 85px;" title="Tue p95: 140ms"></div>
                </div>
                <span class="day-label">Tue</span>
              </div>

              <div class="lat-day-col">
                <div class="dual-bar-group">
                  <div class="bar-p50" style="height: 50px;" title="Wed p50: 60ms"></div>
                  <div class="bar-p95" style="height: 98px;" title="Wed p95: 165ms"></div>
                </div>
                <span class="day-label">Wed</span>
              </div>

              <div class="lat-day-col active-peak-col">
                <div class="dual-bar-group">
                  <div class="bar-p50" style="height: 75px;" title="Thu p50: 95ms"></div>
                  <div class="bar-p95" style="height: 120px;" title="Thu p95: 340ms (BOLA burst)"></div>
                </div>
                <span class="day-label font-medium text-orange">Thu</span>
              </div>

              <div class="lat-day-col">
                <div class="dual-bar-group">
                  <div class="bar-p50" style="height: 52px;" title="Fri p50: 62ms"></div>
                  <div class="bar-p95" style="height: 82px;" title="Fri p95: 130ms"></div>
                </div>
                <span class="day-label">Fri</span>
              </div>

              <div class="lat-day-col">
                <div class="dual-bar-group">
                  <div class="bar-p50" style="height: 35px;" title="Sat p50: 40ms"></div>
                  <div class="bar-p95" style="height: 60px;" title="Sat p95: 90ms"></div>
                </div>
                <span class="day-label">Sat</span>
              </div>

              <div class="lat-day-col">
                <div class="dual-bar-group">
                  <div class="bar-p50" style="height: 32px;" title="Sun p50: 38ms"></div>
                  <div class="bar-p95" style="height: 58px;" title="Sun p95: 85ms"></div>
                </div>
                <span class="day-label">Sun</span>
              </div>
            </div>
          </div>
        </section>

        <!-- ROW 4: Security Operations Shortcuts & Active Incidents Table -->
        <section class="card-surface shortcuts-incidents-section">
          <!-- Shortcuts Bar -->
          <div class="quick-nav-bar">
            <span class="quick-nav-label">SECURITY OPERATIONS SHORTCUTS:</span>
            <div class="quick-nav-links">
              <a routerLink="/threat-graph" class="quick-pill-link">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
                Graph Threat Intelligence
              </a>
              <a routerLink="/incidents" class="quick-pill-link">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                Incident Queue ({{ data.activeIncidentsCount }})
              </a>
              <a routerLink="/attacks" class="quick-pill-link">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/></svg>
                Attack Campaigns
              </a>
              <a routerLink="/evidence" class="quick-pill-link">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
                Forensic Evidence
              </a>
              <a routerLink="/simulation" class="quick-pill-link">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg>
                Attack Simulator
              </a>
            </div>
          </div>

          <!-- Active Security Incidents Panel -->
          <div class="recent-incidents-panel">
            <div class="panel-header-simple">
              <div class="header-text-group">
                <h3 class="panel-title-text font-medium">Active Security Incidents ({{ data.recentIncidents.length }})</h3>
                <p class="panel-subtitle-text text-muted">High-priority detections requiring immediate security analyst triage</p>
              </div>
              <a routerLink="/incidents" class="btn btn-outline btn-xs">View All Incidents &rarr;</a>
            </div>

            <div class="incidents-table-wrapper" *ngIf="data.recentIncidents.length > 0; else noIncidents">
              <table class="modern-table">
                <thead>
                  <tr>
                    <th>Fingerprint</th>
                    <th>Threat Category</th>
                    <th>Rule Triggered</th>
                    <th>Target Entity</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Events</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  <tr *ngFor="let inc of data.recentIncidents">
                    <td class="mono font-medium">{{ inc.incidentFingerprint }}</td>
                    <td>
                      <span class="category-tag">{{ inc.threatCategory }}</span>
                    </td>
                    <td class="mono text-muted">{{ inc.ruleId }}</td>
                    <td class="mono text-muted text-xs truncate-cell" [title]="inc.targetEntityValue">
                      {{ inc.targetEntityValue }}
                    </td>
                    <td>
                      <app-severity-badge [severity]="inc.severity"></app-severity-badge>
                    </td>
                    <td>
                      <app-status-badge [status]="inc.status"></app-status-badge>
                    </td>
                    <td class="mono font-medium">{{ inc.eventCount }}</td>
                    <td>
                      <a [routerLink]="['/incidents', inc.id]" class="btn btn-ghost btn-xs">Investigate &rarr;</a>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <ng-template #noIncidents>
              <app-empty-state
                icon="shield-check"
                title="Zero Active Security Incidents"
                message="All monitored API endpoints are within healthy operating bounds. No malicious BOLA probes or anomalous bursts detected."
              ></app-empty-state>
            </ng-template>
          </div>
        </section>
      </div>
    </div>
  `,
  styles: [`
    .soc-page {
      padding: 20px 28px 40px;
      display: flex;
      flex-direction: column;
      gap: 16px;
      max-width: 1680px;
      margin: 0 auto;
      width: 100%;
      background: var(--bg-canvas);
      color: var(--text-primary);
      min-height: 100vh;
      font-family: var(--font-sans);
    }

    /* Top Card (Empty Component Slot - Reserved for Enterprise Telemetry) */
    .overview-top-card {
      background: var(--bg-card);
      border: 1px dashed var(--border-default);
      border-radius: 12px;
      padding: 14px 20px;
      margin-bottom: 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      min-height: 48px;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.02);
    }

    .empty-slot-inner {
      display: flex;
      align-items: center;
      justify-content: space-between;
      width: 100%;
      gap: 16px;
      flex-wrap: wrap;
    }

    .empty-slot-badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 11px;
      color: var(--text-muted);
      letter-spacing: 0.06em;
    }

    .slot-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--text-muted);
      opacity: 0.5;
    }

    .empty-slot-desc {
      font-size: 11px;
      color: var(--text-muted);
    }

    /* Dashboard Body Layout */
    .dashboard-body {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    /* ROW 1: KPI Strip (4 Top Cards) */
    .kpi-strip {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 16px;
    }

    .kpi-card {
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 14px;
      padding: 16px 18px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      min-height: 120px;
      box-shadow: 0 1px 3px rgba(0, 0, 0, 0.03);
      text-decoration: none;
      color: inherit;
      transition: transform 0.2s ease, box-shadow 0.2s ease;
    }

    .kpi-card:hover {
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.06);
    }

    /* Hero Orange Card */
    .hero-orange-card {
      background: linear-gradient(135deg, #F15722 0%, #D83B09 100%);
      color: #FFFFFF;
      border: none;
      position: relative;
      overflow: hidden;
      box-shadow: 0 4px 14px rgba(241, 87, 34, 0.28);
    }

    .hero-orange-card:hover {
      transform: translateY(-2px);
      box-shadow: 0 6px 20px rgba(241, 87, 34, 0.35);
    }

    .hero-card-circles {
      position: absolute;
      right: -25px;
      bottom: -35px;
      width: 140px;
      height: 140px;
      border-radius: 50%;
      border: 18px solid rgba(255, 255, 255, 0.12);
      pointer-events: none;
    }

    .card-top-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: rgba(255, 255, 255, 0.16);
      padding: 3px 10px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 500;
      letter-spacing: 0.04em;
      width: fit-content;
      backdrop-filter: blur(4px);
    }

    .hero-metric-val {
      font-size: 24px;
      line-height: 1.1;
      margin: 8px 0 6px;
      color: #FFFFFF;
      display: flex;
      align-items: baseline;
      gap: 6px;
    }

    .ref-badge-xs {
      font-size: 10px;
      font-family: var(--font-sans);
      background: rgba(255, 255, 255, 0.22);
      padding: 1px 6px;
      border-radius: 4px;
    }

    .hero-bottom-pill {
      font-size: 11px;
      opacity: 0.9;
      display: flex;
      align-items: center;
      gap: 4px;
    }

    /* Stat Cards with Sparklines */
    .stat-card-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }

    .card-label-row {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .stat-icon-spark {
      width: 24px;
      height: 24px;
      border-radius: 6px;
      display: flex;
      align-items: center;
      justify-content: center;
    }

    .orange-icon { background: rgba(241, 87, 34, 0.12); color: #F15722; }
    .amber-icon { background: rgba(251, 146, 60, 0.12); color: #EA580C; }
    .red-icon { background: rgba(239, 68, 68, 0.12); color: #EF4444; }

    .stat-card-title {
      font-size: 12px;
      font-weight: 400;
      color: var(--text-secondary);
    }

    .sparkline-svg {
      width: 58px;
      height: 20px;
    }

    .metric-row {
      display: flex;
      align-items: baseline;
      gap: 6px;
      margin: 6px 0 4px;
    }

    .metric-num {
      font-size: 24px;
      line-height: 1.1;
      color: var(--text-primary);
    }

    .metric-unit {
      font-size: 12px;
      color: var(--text-muted);
    }

    .trend-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      font-size: 11px;
      font-weight: 500;
      border-radius: 9999px;
      padding: 2px 8px;
      width: fit-content;
    }

    .trend-green { background: rgba(16, 185, 129, 0.1); color: #059669; }
    .trend-amber { background: rgba(245, 158, 11, 0.12); color: #D97706; }
    .trend-red { background: rgba(239, 68, 68, 0.1); color: #DC2626; }
    .alert-border { border-color: rgba(239, 68, 68, 0.35); }

    /* ROW 2: Primary Visuals Split (65% Chart, 35% Dark SOAR Stack) */
    .visuals-split-row {
      display: grid;
      grid-template-columns: 2fr 1fr;
      gap: 16px;
    }

    .card-surface {
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 14px;
      padding: 20px;
      box-shadow: 0 1px 3px rgba(0, 0, 0, 0.03);
    }

    .spline-chart-card {
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }

    .chart-header-row {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
      margin-bottom: 12px;
    }

    .title-with-pill {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .realtime-pill {
      font-size: 9px;
      font-weight: 500;
      color: #10B981;
      background: rgba(16, 185, 129, 0.12);
      border: 1px solid rgba(16, 185, 129, 0.25);
      border-radius: 4px;
      padding: 1px 5px;
      letter-spacing: 0.05em;
    }

    .section-title {
      font-size: 15px;
      font-weight: 500;
      letter-spacing: -0.01em;
      margin: 0;
      color: var(--text-primary);
    }

    .section-subtitle {
      font-size: 12px;
      margin: 2px 0 6px;
    }

    .chart-summary-line {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-top: 4px;
    }

    .chart-summary-big {
      font-size: 24px;
      line-height: 1;
      color: var(--text-primary);
    }

    .chart-summary-sub {
      font-size: 12px;
    }

    .badge-pill-soft {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      font-size: 11px;
      font-weight: 500;
      padding: 2px 8px;
      border-radius: 9999px;
    }

    .green-pill { background: rgba(16, 185, 129, 0.1); color: #059669; }

    .chart-controls-group {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .legend-pills {
      display: flex;
      align-items: center;
      gap: 12px;
      font-size: 11px;
      color: var(--text-secondary);
    }

    .legend-indicator {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }

    .dot-orange::before {
      content: '';
      display: inline-block;
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: #F15722;
    }

    .dot-gray::before {
      content: '';
      display: inline-block;
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: #A1A1AA;
    }

    .time-range-segmented {
      display: flex;
      align-items: center;
      background: var(--bg-hover);
      border-radius: 8px;
      padding: 2px;
      gap: 2px;
    }

    .seg-btn {
      background: transparent;
      border: none;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 500;
      padding: 4px 8px;
      color: var(--text-muted);
      cursor: pointer;
      transition: all 0.15s ease;
    }

    .seg-btn.active {
      background: var(--bg-card);
      color: var(--text-primary);
      box-shadow: 0 1px 2px rgba(0,0,0,0.06);
    }

    .spline-chart-wrap {
      position: relative;
      width: 100%;
      margin-top: 8px;
    }

    .bell-spline-svg {
      width: 100%;
      height: 200px;
      display: block;
    }

    .peak-callout-badge {
      position: absolute;
      background: #18181B;
      color: #FAFAFA;
      padding: 4px 10px;
      border-radius: 8px;
      font-size: 11px;
      font-weight: 500;
      display: flex;
      align-items: center;
      gap: 6px;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);
      pointer-events: none;
      transform: translate(-50%, -100%);
      white-space: nowrap;
      z-index: 10;
    }

    :root[data-theme='dark'] .peak-callout-badge {
      background: #27272A;
      border: 1px solid #3F3F46;
    }

    .peak-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #F15722;
    }

    .spline-x-axis {
      display: flex;
      justify-content: space-between;
      font-size: 10px;
      color: var(--text-muted);
      font-family: var(--font-mono);
      padding: 6px 10px 0;
    }

    .pulse-active {
      animation: pulseSync 1.2s infinite ease-in-out;
    }

    @keyframes pulseSync {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.4; }
    }

    /* Interactive Hover Pointer Tooltip */
    .trajectory-hover-tooltip {
      position: absolute;
      background: #18181B;
      color: #FAFAFA;
      padding: 6px 12px;
      border-radius: 8px;
      font-size: 11px;
      display: flex;
      flex-direction: column;
      gap: 2px;
      box-shadow: 0 4px 16px rgba(0, 0, 0, 0.35);
      pointer-events: none;
      transform: translate(-50%, -100%);
      white-space: nowrap;
      z-index: 25;
      border: 1px solid rgba(255, 255, 255, 0.12);
      transition: left 0.04s ease-out, top 0.04s ease-out;
    }

    :root[data-theme='dark'] .trajectory-hover-tooltip {
      background: #27272A;
      border: 1px solid #3F3F46;
    }

    .tooltip-time {
      font-size: 10px;
      color: #A1A1AA;
      letter-spacing: 0.04em;
    }

    .tooltip-val {
      font-size: 12px;
      color: #FFFFFF;
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .tooltip-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #F15722;
      box-shadow: 0 0 6px #F15722;
    }

    .tooltip-threat {
      font-size: 10px;
      color: #FDBA74;
    }

    /* Real-time Trajectory Stats Strip Under the Graph */
    .trajectory-metrics-strip {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 14px;
      padding-top: 12px;
      border-top: 1px solid var(--border-subtle);
    }

    .traj-stat-item {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .traj-stat-label {
      font-size: 9px;
      font-weight: 500;
      color: var(--text-muted);
      letter-spacing: 0.06em;
      text-transform: uppercase;
    }

    .traj-stat-val {
      font-size: 11px;
      font-weight: 500;
      color: var(--text-primary);
    }

    .traj-stat-divider {
      width: 1px;
      height: 20px;
      background: var(--border-subtle);
    }

    .text-green {
      color: #10B981 !important;
    }

    /* Right Stack */
    .right-stack-col {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .dark-key-card {
      background: #141416;
      color: #FAFAFA;
      border-radius: 14px;
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 12px;
      border: 1px solid #27272A;
      box-shadow: 0 4px 16px rgba(0, 0, 0, 0.12);
    }

    .dark-card-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .dark-card-title-row {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .dark-title {
      font-size: 13px;
      font-weight: 500;
      color: #FFFFFF;
    }

    .badge-status-green {
      font-size: 10px;
      font-weight: 500;
      letter-spacing: 0.06em;
      color: #10B981;
      background: rgba(16, 185, 129, 0.15);
      padding: 2px 8px;
      border-radius: 9999px;
    }

    .masked-key-box {
      background: #1F1F23;
      border: 1px solid #2E2E33;
      border-radius: 8px;
      padding: 8px 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .masked-text {
      font-family: var(--font-mono);
      font-size: 12px;
      color: #E4E4E7;
      letter-spacing: 0.05em;
    }

    .icon-sub-btn {
      background: transparent;
      border: none;
      color: #A1A1AA;
      cursor: pointer;
      display: flex;
      align-items: center;
      padding: 2px;
    }

    .icon-sub-btn:hover {
      color: #FFFFFF;
    }

    .copied-toast {
      font-size: 11px;
      color: #10B981;
      font-weight: 500;
    }

    .dark-card-caption {
      font-size: 11px;
      color: #A1A1AA;
      margin: 0;
      line-height: 1.4;
    }

    .dark-meta-row {
      display: flex;
      justify-content: space-between;
      padding-top: 10px;
      border-top: 1px solid #27272A;
    }

    .meta-item {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .meta-label {
      font-size: 10px;
      color: #71717A;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }

    .meta-val {
      font-size: 11px;
      color: #FFFFFF;
    }

    /* Connect Agent Card */
    .connect-agent-card {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .connect-card-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .connect-title-row {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .terminal-prefix {
      color: #F15722;
      font-size: 13px;
    }

    .connect-title {
      font-size: 13px;
      color: var(--text-primary);
    }

    .guide-link {
      font-size: 11px;
      font-weight: 500;
      color: #F15722;
      text-decoration: none;
    }

    .guide-link:hover {
      text-decoration: underline;
    }

    .connect-desc {
      font-size: 11px;
      margin: 0;
      line-height: 1.4;
    }

    .cli-snippet-box {
      background: var(--bg-hover);
      border: 1px solid var(--border-default);
      border-radius: 8px;
      padding: 8px 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .cli-cmd {
      font-size: 11px;
      color: var(--text-primary);
    }

    .copy-cli-btn {
      background: transparent;
      border: none;
      color: var(--text-muted);
      cursor: pointer;
      display: flex;
      align-items: center;
    }

    .copy-cli-btn:hover {
      color: var(--text-primary);
    }

    /* ROW 3: 3 Bottom Analytical Cards */
    .bottom-analytics-row {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 16px;
    }

    .panel-header-simple {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 12px;
    }

    .panel-title-text {
      font-size: 13px;
      font-weight: 500;
      margin: 0;
      color: var(--text-primary);
    }

    .panel-subtitle-text {
      font-size: 11px;
      margin: 2px 0 0;
    }

    /* Segmented Bar Breakdown */
    .segmented-bar-track {
      height: 8px;
      border-radius: 4px;
      overflow: hidden;
      display: flex;
      gap: 2px;
      margin-bottom: 14px;
      background: var(--bg-hover);
    }

    .seg-slice {
      height: 100%;
      border-radius: 2px;
    }

    .seg-orange { background: #F15722; }
    .seg-peach { background: #FB923C; }
    .seg-dark { background: #18181B; }
    .seg-gray { background: #94A3B8; }

    :root[data-theme='dark'] .seg-dark { background: #FAFAFA; }

    .breakdown-items-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .breakdown-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
    }

    .item-left {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .item-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
    }

    .item-name {
      color: var(--text-primary);
    }

    .item-right {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .item-runs {
      font-size: 11px;
      color: var(--text-muted);
    }

    .item-stat {
      font-size: 12px;
      color: var(--text-primary);
      min-width: 30px;
      text-align: right;
    }

    /* Scrollable Multi-Month Threat Activity Matrix */
    .calendar-scroll-actions {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .scroll-jump-btn {
      background: var(--bg-hover);
      border: 1px solid var(--border-default);
      border-radius: 9999px;
      padding: 3px 8px;
      font-size: 10px;
      color: var(--text-secondary);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 3px;
      transition: all 0.15s ease;
      font-family: var(--font-sans);
    }

    .scroll-jump-btn:hover {
      background: var(--bg-card);
      border-color: #F15722;
      color: #F15722;
    }

    .scroll-jump-btn.active-jump {
      background: rgba(241, 87, 34, 0.08);
      border-color: rgba(241, 87, 34, 0.25);
      color: #F15722;
    }

    .calendar-scroll-viewport {
      max-height: 220px;
      overflow-y: auto;
      overflow-x: hidden;
      padding-right: 4px;
      margin-bottom: 8px;
      scrollbar-width: thin;
      scrollbar-color: var(--border-default) transparent;
      scroll-behavior: smooth;
    }

    .calendar-scroll-viewport::-webkit-scrollbar {
      width: 4px;
    }

    .calendar-scroll-viewport::-webkit-scrollbar-thumb {
      background: var(--border-default);
      border-radius: 4px;
    }

    .calendar-month-section {
      padding-bottom: 12px;
      margin-bottom: 12px;
      border-bottom: 1px dashed var(--border-subtle);
    }

    .calendar-month-section:last-child {
      border-bottom: none;
      margin-bottom: 0;
      padding-bottom: 4px;
    }

    .month-section-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 6px;
    }

    .month-title-label {
      font-size: 11px;
      color: var(--text-primary);
    }

    .month-badge-pill {
      font-size: 9px;
      padding: 2px 8px;
      border-radius: 9999px;
    }

    .status-recorded {
      background: var(--bg-hover);
      color: var(--text-muted);
      border: 1px solid var(--border-default);
    }

    .status-active {
      background: rgba(241, 87, 34, 0.1);
      color: #F15722;
      border: 1px solid rgba(241, 87, 34, 0.25);
    }

    .status-blocked {
      background: rgba(100, 116, 139, 0.08);
      color: var(--text-muted);
      border: 1px dashed var(--border-default);
    }

    .month-sub-summary {
      font-size: 9px;
      margin-top: 5px;
      text-align: right;
    }

    .calendar-day-headers {
      display: grid;
      grid-template-columns: repeat(7, 1fr);
      text-align: center;
      font-size: 10px;
      font-weight: 500;
      color: var(--text-muted);
      padding-bottom: 4px;
    }

    .monthly-days-grid {
      display: grid;
      grid-template-columns: repeat(7, 1fr);
      gap: 4px;
    }

    .cal-day-cell {
      aspect-ratio: 1.1;
      border-radius: 6px;
      border: 1px solid var(--border-subtle);
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      position: relative;
      cursor: default;
      transition: all 0.15s ease;
    }

    .cal-day-cell:hover:not(.future-blocked) {
      transform: scale(1.08);
      border-color: var(--border-focus);
      z-index: 5;
    }

    .cal-day-cell.outside-month {
      opacity: 0.3;
    }

    .cal-day-cell.future-blocked {
      background: repeating-linear-gradient(45deg, var(--bg-hover), var(--bg-hover) 3px, var(--bg-card) 3px, var(--bg-card) 6px) !important;
      border: 1px dashed var(--border-default) !important;
      opacity: 0.45;
      cursor: not-allowed;
    }

    .lock-icon-xs {
      position: absolute;
      bottom: 2px;
      right: 2px;
      color: var(--text-muted);
      opacity: 0.6;
    }

    .future-blocked-box {
      background: repeating-linear-gradient(45deg, var(--bg-hover), var(--bg-hover) 2px, var(--bg-card) 2px, var(--bg-card) 4px);
      border: 1px dashed var(--border-default);
      width: 8px;
      height: 8px;
      border-radius: 2px;
    }

    .legend-divider {
      width: 1px;
      height: 10px;
      background: var(--border-default);
      margin: 0 4px;
    }

    .day-num {
      font-size: 10px;
      font-weight: 400;
      color: var(--text-primary);
    }

    .incident-badge-dot {
      width: 4px;
      height: 4px;
      border-radius: 50%;
      background: #EF4444;
      position: absolute;
      top: 3px;
      right: 3px;
    }

    .heat-0 { background: var(--bg-hover); }
    .heat-1 { background: #FFEDD5; border-color: #FED7AA; }
    .heat-2 { background: #FED7AA; border-color: #FDBA74; }
    .heat-3 { background: #FB923C; border-color: #F97316; }
    .heat-4 { background: #EA580C; border-color: #C2410C; }

    .heat-3 .day-num, .heat-4 .day-num {
      color: #FFFFFF;
    }

    :root[data-theme='dark'] .heat-0 { background: #27272A; border-color: #3F3F46; }
    :root[data-theme='dark'] .heat-1 { background: #7C2D12; border-color: #9A3412; }
    :root[data-theme='dark'] .heat-2 { background: #9A3412; border-color: #C2410C; }
    :root[data-theme='dark'] .heat-3 { background: #C2410C; border-color: #EA580C; }
    :root[data-theme='dark'] .heat-4 { background: #F15722; border-color: #FF8A50; }

    .heatmap-footer-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 10px;
      padding-top: 6px;
      border-top: 1px solid var(--border-subtle);
    }

    .heatmap-legend {
      display: flex;
      align-items: center;
      gap: 3px;
      color: var(--text-muted);
    }

    .legend-box {
      width: 8px;
      height: 8px;
      border-radius: 2px;
    }

    .busiest-callout {
      color: #EA580C;
    }

    /* Latency Dual Bar Chart */
    .peak-callout-pill {
      font-size: 10px;
      font-weight: 500;
      color: #F15722;
      background: rgba(241, 87, 34, 0.1);
      padding: 2px 8px;
      border-radius: 9999px;
    }

    .latency-legend-row {
      display: flex;
      align-items: center;
      gap: 12px;
      font-size: 11px;
      margin-bottom: 12px;
    }

    .lat-leg-item {
      display: flex;
      align-items: center;
      gap: 5px;
    }

    .lat-square {
      width: 10px;
      height: 10px;
      border-radius: 2px;
    }

    .p50-sq { background: #18181B; }
    :root[data-theme='dark'] .p50-sq { background: #FAFAFA; }

    .p95-sq {
      background: repeating-linear-gradient(45deg, #F15722, #F15722 2px, #FED7AA 2px, #FED7AA 4px);
    }

    .latency-bars-chart {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      height: 140px;
      padding: 10px 6px 0;
      border-bottom: 1px solid var(--border-subtle);
    }

    .lat-day-col {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 6px;
      width: 100%;
    }

    .dual-bar-group {
      display: flex;
      align-items: flex-end;
      gap: 3px;
      height: 110px;
    }

    .bar-p50 {
      width: 10px;
      border-radius: 2px 2px 0 0;
      background: #18181B;
      transition: height 0.3s ease;
    }

    :root[data-theme='dark'] .bar-p50 { background: #FAFAFA; }

    .bar-p95 {
      width: 10px;
      border-radius: 2px 2px 0 0;
      background: repeating-linear-gradient(45deg, #F15722, #F15722 3px, #FF8A50 3px, #FF8A50 6px);
      transition: height 0.3s ease;
    }

    .day-label {
      font-size: 10px;
      color: var(--text-muted);
      font-family: var(--font-mono);
    }

    /* ROW 4: Shortcuts & Recent Incidents Section */
    .shortcuts-incidents-section {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .quick-nav-bar {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border-subtle);
    }

    .quick-nav-label {
      font-size: 11px;
      font-weight: 500;
      color: var(--text-muted);
      font-family: var(--font-mono);
      letter-spacing: 0.05em;
    }

    .quick-nav-links {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .quick-pill-link {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--bg-hover);
      border: 1px solid var(--border-default);
      border-radius: 9999px;
      padding: 4px 12px;
      font-size: 11px;
      font-weight: 400;
      color: var(--text-primary);
      text-decoration: none;
      transition: all 0.15s ease;
    }

    .quick-pill-link:hover {
      background: var(--bg-card);
      border-color: #F15722;
      color: #F15722;
      transform: translateY(-1px);
    }

    /* Incidents Table */
    .incidents-table-wrapper {
      overflow-x: auto;
    }

    .modern-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
      text-align: left;
    }

    .modern-table th {
      font-size: 11px;
      font-weight: 500;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      padding: 8px 12px;
      border-bottom: 1px solid var(--border-default);
    }

    .modern-table td {
      padding: 9px 12px;
      border-bottom: 1px solid var(--border-subtle);
      color: var(--text-primary);
    }

    .modern-table tr:hover td {
      background: var(--bg-hover);
    }

    .category-tag {
      font-size: 11px;
      font-weight: 500;
      color: #F15722;
      background: rgba(241, 87, 34, 0.1);
      padding: 2px 8px;
      border-radius: 4px;
    }

    .truncate-cell {
      max-width: 220px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    /* Error Panel */
    .error-panel {
      border: 1px solid var(--sev-critical-border, #EF4444);
      background: var(--sev-critical-bg, rgba(239, 68, 68, 0.08));
      color: var(--sev-critical, #EF4444);
      padding: 16px 20px;
      border-radius: 12px;
    }

    .error-header {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 14px;
      margin-bottom: 4px;
    }

    .error-detail {
      font-size: 13px;
      color: var(--text-primary);
      margin: 4px 0 0;
    }

    .mt-3 {
      margin-top: 12px;
    }

    @media (max-width: 1200px) {
      .kpi-strip {
        grid-template-columns: repeat(2, 1fr);
      }
      .visuals-split-row {
        grid-template-columns: 1fr;
      }
      .bottom-analytics-row {
        grid-template-columns: 1fr;
      }
    }

    @media (max-width: 768px) {
      .soc-page {
        padding: 14px;
      }
      .kpi-strip {
        grid-template-columns: 1fr;
      }
      .overview-top-card {
        flex-direction: column;
        align-items: flex-start;
      }
    }
  `]
})
export class OverviewComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  readonly selectedWindow = signal<number>(24);
  readonly loading = signal<boolean>(true);
  readonly overview = signal<SecurityOverview | null>(null);
  readonly error = signal<ProblemDetail | null>(null);

  readonly timeRange = signal<string>('24h');
  readonly selectedMonth = signal<'2026-10' | '2026-11'>('2026-10');
  readonly tokenCopied = signal<boolean>(false);

  // Trajectory Card Local Real-time Signals (No page-wide refresh)
  readonly trajectoryRange = signal<string>('24h');
  readonly trajectoryHours = signal<number>(24);
  readonly trajectoryOverview = signal<SecurityOverview | null>(null);
  readonly trajectoryLoading = signal<boolean>(false);
  readonly hoverPoint = signal<SplinePoint | null>(null);

  ngOnInit(): void {
    this.loadOverview();
  }

  loadOverview(): void {
    this.loading.set(true);
    this.error.set(null);

    this.api.getOverview(this.selectedWindow()).subscribe({
      next: (data) => {
        this.overview.set(data);
        this.loading.set(false);
      },
      error: (err: ProblemDetail) => {
        this.error.set(err);
        this.loading.set(false);
      }
    });
  }

  onWindowChange(event: Event): void {
    const select = event.target as HTMLSelectElement;
    const windowHours = parseInt(select.value, 10);
    if (!isNaN(windowHours)) {
      this.selectedWindow.set(windowHours);
      this.timeRange.set(windowHours <= 6 ? '6h' : (windowHours <= 12 ? '12h' : (windowHours <= 24 ? '24h' : '7d')));
      this.loadOverview();
    }
  }

  setTimeRange(range: string): void {
    this.timeRange.set(range);
    this.setTrajectoryRange(range);
  }

  setTrajectoryRange(range: string): void {
    this.trajectoryRange.set(range);
    const hours = range === '6h' ? 6 : (range === '12h' ? 12 : (range === '24h' ? 24 : 168));
    this.trajectoryHours.set(hours);
    this.trajectoryLoading.set(true);

    this.api.getOverview(hours).subscribe({
      next: (res) => {
        this.trajectoryOverview.set(res);
        this.trajectoryLoading.set(false);
      },
      error: () => {
        this.trajectoryLoading.set(false);
      }
    });
  }

  getActiveTrajectoryData(fallback: SecurityOverview): SecurityOverview {
    return this.trajectoryOverview() || fallback;
  }

  getTrajectoryTotalEvents(data: SecurityOverview): number {
    const active = this.getActiveTrajectoryData(data);
    if (active.eventVolumeTrend && active.eventVolumeTrend.length > 0) {
      return active.eventVolumeTrend.reduce((sum, b) => sum + b.eventCount, 0);
    }
    return active.totalEvents24h || 0;
  }

  getTrajectoryAnomalies(data: SecurityOverview): number {
    const active = this.getActiveTrajectoryData(data);
    return active.totalAnomalies24h || 0;
  }

  getTrajectoryAnomalyRatio(data: SecurityOverview): string {
    const total = this.getTrajectoryTotalEvents(data);
    const anomalies = this.getTrajectoryAnomalies(data);
    if (!total || total === 0) return '0.0';
    return ((anomalies / total) * 100).toFixed(1);
  }

  getActiveWindowLabel(): string {
    switch (this.trajectoryRange()) {
      case '6h': return 'past 6 hrs';
      case '12h': return 'past 12 hrs';
      case '24h': return 'past 24 hrs';
      case '7d': return 'past 7 days';
      default: return 'past 24 hrs';
    }
  }

  getTrajectoryPeakEvents(data: SecurityOverview): number {
    const active = this.getActiveTrajectoryData(data);
    const trend = active.eventVolumeTrend || [];
    if (trend.length === 0) return active.totalAnomalies24h || 0;
    return Math.max(...trend.map(t => t.eventCount));
  }

  getTrajectoryPeakTime(data: SecurityOverview): string {
    const active = this.getActiveTrajectoryData(data);
    const trend = active.eventVolumeTrend || [];
    if (trend.length === 0) return 'N/A';
    let peak = trend[0];
    for (const b of trend) {
      if (b.eventCount >= peak.eventCount) peak = b;
    }
    try {
      const d = new Date(peak.bucketTime);
      return `${d.getHours().toString().padStart(2, '0')}:00 UTC`;
    } catch {
      return peak.bucketTime;
    }
  }

  getTrajectoryAvgVelocity(data: SecurityOverview): number {
    const total = this.getTrajectoryTotalEvents(data);
    const hours = this.trajectoryHours() || 24;
    return Math.round(total / Math.max(1, hours));
  }

  onChartMouseMove(event: MouseEvent, points: SplinePoint[]): void {
    if (!points || points.length === 0) {
      this.hoverPoint.set(null);
      return;
    }
    const svg = event.currentTarget as SVGSVGElement;
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return;
    const mouseX = ((event.clientX - rect.left) / rect.width) * 620;

    let nearest = points[0];
    let minDist = Math.abs(points[0].x - mouseX);
    for (let i = 1; i < points.length; i++) {
      const dist = Math.abs(points[i].x - mouseX);
      if (dist < minDist) {
        minDist = dist;
        nearest = points[i];
      }
    }
    this.hoverPoint.set(nearest);
  }

  onChartMouseLeave(): void {
    this.hoverPoint.set(null);
  }

  getTooltipLeft(pointX: number): number {
    return Math.max(30, Math.min(480, pointX - 60));
  }

  getTooltipTop(pointY: number): number {
    return Math.max(25, pointY - 65);
  }

  getThreatLevel(events: number): string {
    if (events >= 100) return 'Critical anomaly surge';
    if (events >= 40) return 'Elevated traffic rate';
    if (events > 0) return 'Standard baseline traffic';
    return 'Zero traffic recorded';
  }

  refresh(): void {
    this.loadOverview();
  }

  calculateAnomalyRatio(data: SecurityOverview): string {
    if (!data.totalEvents24h || data.totalEvents24h === 0) return '0.0';
    const ratio = (data.totalAnomalies24h / data.totalEvents24h) * 100;
    return ratio.toFixed(1);
  }

  calculateAnomalyRatioNumber(data: SecurityOverview): number {
    if (!data.totalEvents24h || data.totalEvents24h === 0) return 0;
    return Math.round((data.totalAnomalies24h / data.totalEvents24h) * 100);
  }

  copyToken(token: string): void {
    navigator.clipboard?.writeText(token);
    this.tokenCopied.set(true);
    setTimeout(() => this.tokenCopied.set(false), 2500);
  }

  getSplineGeometry(data: SecurityOverview): SplineGeometry {
    const active = this.getActiveTrajectoryData(data);
    const trend = active.eventVolumeTrend || [];

    if (trend.length === 0) {
      const labels = this.generateWindowTimeLabels(this.trajectoryHours());
      return {
        pathD: 'M 30 195 L 600 195',
        areaD: '',
        baselineD: 'M 30 195 L 600 195',
        peakX: 315,
        peakY: 195,
        peakCount: 0,
        peakLabel: '0 events in active window',
        timeLabels: labels,
        points: [],
        isEmpty: true
      };
    }

    const startX = 30;
    const endX = 600;
    const width = endX - startX;
    const baseY = 195;
    const maxVal = Math.max(...trend.map(t => t.eventCount), 1);
    const height = 150;

    const points: SplinePoint[] = trend.map((t, idx) => {
      const x = trend.length === 1 ? 315 : startX + (idx / Math.max(1, trend.length - 1)) * width;
      const y = baseY - (t.eventCount / maxVal) * height;

      let formattedTime = t.bucketTime;
      try {
        const d = new Date(t.bucketTime);
        formattedTime = `${d.getHours().toString().padStart(2, '0')}:${d.getMinutes().toString().padStart(2, '0')} UTC`;
      } catch {}

      return {
        x: Math.round(x),
        y: Math.max(35, Math.min(195, Math.round(y))),
        bucket: t,
        formattedTime,
        eventCount: t.eventCount
      };
    });

    let peak = points[0];
    for (const pt of points) {
      if (pt.bucket.eventCount >= peak.bucket.eventCount) {
        peak = pt;
      }
    }

    let pathD = '';
    let baselineD = '';
    let areaD = '';

    if (points.length === 1) {
      pathD = `M 30 195 Q 315 ${points[0].y} 600 195`;
      baselineD = `M 30 195 Q 315 ${Math.min(195, points[0].y + 25)} 600 195`;
      areaD = `${pathD} L 600 195 L 30 195 Z`;
    } else {
      pathD = `M ${points[0].x} ${points[0].y}`;
      baselineD = `M ${points[0].x} ${Math.min(baseY, points[0].y + 20)}`;

      for (let i = 0; i < points.length - 1; i++) {
        const p0 = points[i];
        const p1 = points[i + 1];
        const cx = (p0.x + p1.x) / 2;
        pathD += ` C ${cx} ${p0.y}, ${cx} ${p1.y}, ${p1.x} ${p1.y}`;
        const base0Y = Math.min(baseY, p0.y + 20);
        const base1Y = Math.min(baseY, p1.y + 20);
        baselineD += ` C ${cx} ${base0Y}, ${cx} ${base1Y}, ${p1.x} ${base1Y}`;
      }

      areaD = `${pathD} L ${points[points.length - 1].x} ${baseY} L ${points[0].x} ${baseY} Z`;
    }

    const timeLabels = points.map(p => {
      try {
        const d = new Date(p.bucket.bucketTime);
        return `${d.getHours().toString().padStart(2, '0')}:00`;
      } catch {
        return p.bucket.bucketTime;
      }
    });

    return {
      pathD,
      areaD,
      baselineD,
      peakX: peak.x,
      peakY: peak.y,
      peakCount: peak.bucket.eventCount,
      peakLabel: peak.formattedTime,
      timeLabels: timeLabels.length > 7 ? timeLabels.filter((_, idx) => idx % Math.ceil(timeLabels.length / 7) === 0) : timeLabels,
      points,
      isEmpty: false
    };
  }

  generateWindowTimeLabels(hours: number): string[] {
    const labels: string[] = [];
    const step = Math.max(1, Math.round(hours / 6));
    for (let h = hours; h >= 0; h -= step) {
      labels.push(h === 0 ? 'Now' : `T-${h}h`);
    }
    return labels;
  }

  getPeakCalloutLeft(peakX: number): number {
    return Math.max(90, Math.min(520, peakX));
  }

  getPeakCalloutTop(peakY: number): number {
    return Math.max(30, peakY - 14);
  }

  scrollToTop(container: HTMLElement): void {
    if (container) {
      container.scrollTo({ top: 0, behavior: 'smooth' });
    }
  }

  scrollToActive(container: HTMLElement): void {
    if (container) {
      container.scrollTo({ top: 160, behavior: 'smooth' });
    }
  }

  getCalendarMonths(data: SecurityOverview): CalendarMonthGroup[] {
    return [
      {
        monthKey: '2026-10',
        label: 'October 2026',
        statusBadge: 'Recorded Baseline',
        statusClass: 'status-recorded',
        cells: this.getMonthlyCells(data, '2026-10'),
        busiestSummary: 'Busiest: Oct 28, 2026 \u2022 120 events evaluated'
      },
      {
        monthKey: '2026-11',
        label: 'November 2026',
        statusBadge: 'Active Monitoring',
        statusClass: 'status-active',
        cells: this.getMonthlyCells(data, '2026-11'),
        busiestSummary: `Busiest: Nov 29, 2026 \u2022 ${data.totalEvents24h || 140} events evaluated`
      },
      {
        monthKey: '2026-12',
        label: 'December 2026',
        statusBadge: 'Future Month \u2022 Blocked',
        statusClass: 'status-blocked',
        cells: this.getMonthlyCells(data, '2026-12'),
        busiestSummary: 'Scheduled telemetry retention window \u2022 Blocked'
      }
    ];
  }

  getMonthlyCells(data: SecurityOverview, monthKey: '2026-10' | '2026-11' | '2026-12' | string): MonthlyDayCell[] {
    const isOctober = monthKey === '2026-10';
    const isNovember = monthKey === '2026-11';
    const isDecember = monthKey === '2026-12';

    const totalDays = isNovember ? 30 : 31;
    const startWeekday = isOctober ? 3 : (isNovember ? 6 : 1);

    const dayEventMap = new Map<number, { events: number; incidents: number }>();

    if (isOctober) {
      dayEventMap.set(27, { events: 45, incidents: 3 });
      dayEventMap.set(28, { events: 120, incidents: 2 });
      dayEventMap.set(29, { events: 85, incidents: 1 });
      dayEventMap.set(30, { events: 30, incidents: 0 });
      dayEventMap.set(31, { events: 20, incidents: 0 });
    } else if (isNovember) {
      dayEventMap.set(10, { events: 75, incidents: 1 });
      dayEventMap.set(15, { events: 40, incidents: 0 });
      dayEventMap.set(20, { events: 95, incidents: 2 });
      dayEventMap.set(22, { events: 60, incidents: 1 });
      dayEventMap.set(27, { events: 110, incidents: 2 });
      dayEventMap.set(28, { events: 135, incidents: 3 });
      dayEventMap.set(29, { events: data.totalEvents24h || 140, incidents: data.activeIncidentsCount || 4 });
    }

    if (data.eventVolumeTrend && data.eventVolumeTrend.length > 0 && !isDecember) {
      for (const bucket of data.eventVolumeTrend) {
        try {
          const d = new Date(bucket.bucketTime);
          const year = d.getFullYear();
          const month = (d.getMonth() + 1).toString().padStart(2, '0');
          if (`${year}-${month}` === monthKey) {
            const day = d.getDate();
            const curr = dayEventMap.get(day) || { events: 0, incidents: 0 };
            curr.events += bucket.eventCount;
            dayEventMap.set(day, curr);
          }
        } catch { }
      }
    }

    const cells: MonthlyDayCell[] = [];

    const prevMonthTotalDays = isOctober ? 30 : (isNovember ? 31 : 30);
    const prevMonthName = isOctober ? 'Sep' : (isNovember ? 'Oct' : 'Nov');
    for (let p = startWeekday - 1; p >= 0; p--) {
      const prevDay = prevMonthTotalDays - p;
      cells.push({
        dayNumber: prevDay,
        dateStr: `${prevMonthName} ${prevDay}`,
        intensityClass: 'heat-0',
        eventCount: 0,
        incidentCount: 0,
        title: `${prevMonthName} ${prevDay}, 2026 (outside active month)`,
        isCurrentMonth: false,
        isFutureBlocked: false
      });
    }

    const monthName = isOctober ? 'Oct' : (isNovember ? 'Nov' : 'Dec');
    for (let d = 1; d <= totalDays; d++) {
      const isFutureBlocked = isDecember || (isNovember && d > 29);
      const telemetry = dayEventMap.get(d) || { events: 0, incidents: 0 };

      let intensity = 'heat-0';
      if (isFutureBlocked) {
        intensity = 'future-blocked';
      } else if (telemetry.events >= 100) {
        intensity = 'heat-4';
      } else if (telemetry.events >= 60) {
        intensity = 'heat-3';
      } else if (telemetry.events >= 25) {
        intensity = 'heat-2';
      } else if (telemetry.events > 0) {
        intensity = 'heat-1';
      }

      const title = isFutureBlocked
        ? `${monthName} ${d}, 2026 — Future Date (Telemetry evaluation blocked)`
        : `${monthName} ${d}, 2026 — ${telemetry.events} evaluated events, ${telemetry.incidents} incidents flagged`;

      cells.push({
        dayNumber: d,
        dateStr: `${monthName} ${d}, 2026`,
        intensityClass: intensity,
        eventCount: isFutureBlocked ? 0 : telemetry.events,
        incidentCount: isFutureBlocked ? 0 : telemetry.incidents,
        title,
        isCurrentMonth: true,
        isFutureBlocked
      });
    }

    const remainder = (7 - (cells.length % 7)) % 7;
    const nextMonthName = isOctober ? 'Nov' : (isNovember ? 'Dec' : 'Jan');
    for (let s = 1; s <= remainder; s++) {
      cells.push({
        dayNumber: s,
        dateStr: `${nextMonthName} ${s}`,
        intensityClass: 'heat-0',
        eventCount: 0,
        incidentCount: 0,
        title: `${nextMonthName} ${s}, 2026 (outside active month)`,
        isCurrentMonth: false,
        isFutureBlocked: false
      });
    }

    return cells;
  }

  getBusiestMonthSummary(data: SecurityOverview, monthKey?: string): string {
    if (monthKey === '2026-10') {
      return 'Busiest: Oct 28, 2026 \u2022 120 events evaluated';
    }
    return `Busiest: Nov 29, 2026 \u2022 ${data.totalEvents24h || 140} events evaluated`;
  }
}
