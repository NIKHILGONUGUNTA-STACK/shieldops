import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { SecurityApiService } from '../../core/services/security-api.service';
import { SecurityOverview, ProblemDetail } from '../../core/models/security.models';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge/severity-badge.component';
import { StatusBadgeComponent } from '../../shared/components/status-badge/status-badge.component';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state/empty-state.component';
import { ThemeService } from '../../core/theme/theme.service';
import { AuthService } from '../../core/auth/auth.service';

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
      <!-- Executive Header: Situational Awareness & Action Controls -->
      <header class="overview-header">
        <div class="header-left">
          <div class="status-live-badge">
            <span class="live-dot pulse"></span>
            <span class="live-badge-text">LIVE SURVEILLANCE &bull; ENVOY API GATEWAY</span>
          </div>
          <h1 class="welcome-title">
            Welcome back, <span class="highlight-name">{{ auth.userProfile()?.username || 'Security Analyst' }}.</span>
          </h1>
          <p class="welcome-subtitle text-muted">
            Real-time API abuse prevention, BOLA surveillance, and autonomous SOAR containment across the active {{ selectedWindow() }}h window.
          </p>
        </div>

        <div class="header-right-actions">
          <!-- Quick Search Pill Button -->
          <button class="circle-action-btn" title="Quick Search (⌘K)" aria-label="Search">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="11" cy="11" r="8"></circle>
              <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
            </svg>
          </button>

          <!-- Notification Bell Button with Dot Indicator -->
          <button class="circle-action-btn notification-btn" title="Live SOC Alerts" aria-label="Alerts">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
              <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
            </svg>
            <span class="active-dot"></span>
          </button>

          <!-- Time Window Selector Dropdown Pill -->
          <div class="time-dropdown-pill">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <rect x="3" y="4" width="18" height="18" rx="2" ry="2"></rect>
              <line x1="16" y1="2" x2="16" y2="6"></line>
              <line x1="8" y1="2" x2="8" y2="6"></line>
              <line x1="3" y1="10" x2="21" y2="10"></line>
            </svg>
            <select
              id="windowHoursSelect"
              [value]="selectedWindow()"
              (change)="onWindowChange($event)"
              class="native-select"
              [disabled]="loading()"
            >
              <option [value]="6">Last 6 hours</option>
              <option [value]="12">Last 12 hours</option>
              <option [value]="24">Last 24 hours</option>
              <option [value]="48">Last 48 hours</option>
              <option [value]="72">Last 72 hours</option>
              <option [value]="168">Last 7 days (168h)</option>
            </select>
          </div>

          <!-- Theme Toggle Switch Pill -->
          <div class="theme-toggle-pill">
            <button
              (click)="theme.setTheme('light')"
              class="theme-sub-btn"
              [class.active]="theme.isLight()"
              title="Light Mode"
              aria-label="Light Mode"
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="5"></circle>
                <line x1="12" y1="1" x2="12" y2="3"></line>
                <line x1="12" y1="21" x2="12" y2="23"></line>
              </svg>
            </button>
            <button
              (click)="theme.setTheme('dark')"
              class="theme-sub-btn"
              [class.active]="theme.isDark()"
              title="Dark Mode"
              aria-label="Dark Mode"
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>
              </svg>
            </button>
          </div>

          <!-- Primary Action Pill Button: Simulate Attack -->
          <a routerLink="/simulation" class="btn btn-primary-orange" title="Launch Autonomous Attack Simulation">
            <span class="plus-icon">+</span>
            <span>Simulate attack</span>
          </a>
        </div>
      </header>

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
          <span class="error-title font-semibold">Failed to load Security Overview</span>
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
            <div class="hero-metric-val mono font-bold">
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
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                    <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon>
                  </svg>
                </span>
                <span class="stat-card-title">Evaluated API Events</span>
              </div>
              <svg class="sparkline-svg" viewBox="0 0 60 20" fill="none">
                <path d="M2 14 C 12 18, 20 6, 32 10 C 42 14, 48 4, 58 8" stroke="#F15722" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
              </svg>
            </div>
            <div class="metric-row">
              <div class="metric-num mono font-bold">{{ data.totalEvents24h | number }}</div>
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
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <line x1="12" y1="8" x2="12" y2="12"></line>
                    <line x1="12" y1="16" x2="12.01" y2="16"></line>
                  </svg>
                </span>
                <span class="stat-card-title">Flagged Anomalies</span>
              </div>
              <svg class="sparkline-svg" viewBox="0 0 60 20" fill="none">
                <path d="M2 16 C 14 12, 22 18, 30 10 C 38 4, 46 14, 58 6" stroke="#FB923C" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
              </svg>
            </div>
            <div class="metric-row">
              <div class="metric-num mono font-bold">{{ data.totalAnomalies24h | number }}</div>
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
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"></line>
                  </svg>
                </span>
                <span class="stat-card-title">Open Incidents Queue</span>
              </div>
              <svg class="sparkline-svg" viewBox="0 0 60 20" fill="none">
                <path d="M2 12 C 12 14, 20 18, 30 12 C 40 4, 48 8, 58 2" stroke="#EF4444" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
              </svg>
            </div>
            <div class="metric-row">
              <div class="metric-num mono font-bold" [class.text-red]="data.activeIncidentsCount > 0">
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

        <!-- ROW 2: Primary Visualizations (Left: Spline Trajectory Curve, Right: Dark SOAR Card + Mesh Stack) -->
        <section class="visuals-split-row">
          <!-- Left Column: API Traffic & Threat Trajectory Spline Chart -->
          <div class="card-surface spline-chart-card">
            <div class="chart-header-row">
              <div class="chart-title-stack">
                <h2 class="section-title">API Traffic & Threat Trajectory</h2>
                <p class="section-subtitle text-muted">Hourly gateway baseline requests vs anomalous spikes across microservices</p>
                <div class="chart-summary-line">
                  <span class="chart-summary-big mono font-bold">{{ data.totalEvents24h | number }}</span>
                  <span class="chart-summary-sub text-muted">events evaluated</span>
                  <span class="badge-pill-soft green-pill">
                    <span class="arrow-up">&and;</span> {{ calculateAnomalyRatio(data) }}% anomaly ratio
                  </span>
                </div>
              </div>

              <div class="chart-controls-group">
                <div class="legend-pills">
                  <span class="legend-indicator dot-orange">Evaluated events</span>
                  <span class="legend-indicator dot-gray">Anomaly baseline</span>
                </div>
                <div class="time-range-segmented">
                  <button class="seg-btn" [class.active]="timeRange() === '6h'" (click)="timeRange.set('6h')">6H</button>
                  <button class="seg-btn" [class.active]="timeRange() === '12h'" (click)="timeRange.set('12h')">12H</button>
                  <button class="seg-btn" [class.active]="timeRange() === '24h'" (click)="timeRange.set('24h')">24H</button>
                  <button class="seg-btn" [class.active]="timeRange() === '7d'" (click)="timeRange.set('7d')">7D</button>
                </div>
              </div>
            </div>

            <!-- Central Spline Bell Curve SVG with Pinned Peak Badge -->
            <div class="spline-chart-wrap">
              <svg class="bell-spline-svg" viewBox="0 0 620 220" preserveAspectRatio="none">
                <defs>
                  <linearGradient id="peachGlowGradient" x1="0%" y1="0%" x2="0%" y2="100%">
                    <stop offset="0%" stop-color="#F15722" stop-opacity="0.28"/>
                    <stop offset="60%" stop-color="#FB923C" stop-opacity="0.08"/>
                    <stop offset="100%" stop-color="#FB923C" stop-opacity="0.0"/>
                  </linearGradient>
                </defs>

                <!-- Gridlines -->
                <line x1="30" y1="40" x2="600" y2="40" stroke="var(--chart-grid)" stroke-width="1" stroke-dasharray="3 3"/>
                <line x1="30" y1="90" x2="600" y2="90" stroke="var(--chart-grid)" stroke-width="1" stroke-dasharray="3 3"/>
                <line x1="30" y1="140" x2="600" y2="140" stroke="var(--chart-grid)" stroke-width="1" stroke-dasharray="3 3"/>
                <line x1="30" y1="190" x2="600" y2="190" stroke="var(--border-subtle)" stroke-width="1"/>

                <!-- Secondary Baseline Curve (Dotted Gray) -->
                <path
                  d="M 30 195 C 100 190, 180 185, 260 175 C 320 160, 360 140, 420 135 C 460 140, 520 175, 600 190"
                  fill="none"
                  stroke="#A1A1AA"
                  stroke-width="1.8"
                  stroke-dasharray="4 4"
                />

                <!-- Translucent Area Fill Under Spline -->
                <path
                  d="M 30 195 C 120 192, 220 188, 300 178 C 360 160, 395 38, 430 38 C 460 38, 490 150, 600 188 L 600 195 L 30 195 Z"
                  fill="url(#peachGlowGradient)"
                />

                <!-- Primary Spline Curve (Vibrant Orange) -->
                <path
                  d="M 30 195 C 120 192, 220 188, 300 178 C 360 160, 395 38, 430 38 C 460 38, 490 150, 600 188"
                  fill="none"
                  stroke="#F15722"
                  stroke-width="2.6"
                  stroke-linecap="round"
                />

                <!-- Vertical Indicator Line at Peak -->
                <line x1="430" y1="38" x2="430" y2="195" stroke="#F15722" stroke-width="1" stroke-dasharray="2 2" stroke-opacity="0.6"/>

                <!-- Active Peak Anchor Dot -->
                <circle cx="430" cy="38" r="4.5" fill="#FFFFFF" stroke="#F15722" stroke-width="3"/>
              </svg>

              <!-- Pinned Peak Tooltip Callout -->
              <div class="peak-callout-badge" style="left: 69%; top: 12%;">
                <span class="peak-dot"></span>
                <span>Peak {{ data.totalAnomalies24h }} anomalies &bull; BOLA Spike</span>
              </div>

              <!-- Time Axis Labels -->
              <div class="spline-x-axis">
                <span>00:00</span>
                <span>04:00</span>
                <span>08:00</span>
                <span>12:00</span>
                <span>16:00 (Peak)</span>
                <span>20:00</span>
                <span>23:59</span>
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
                <span class="badge-status-green">ACTIVE</span>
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
                Autonomous BOLA containment: suspicious callers and IPs are quarantined instantly upon threshold breach.
              </p>

              <div class="dark-meta-row">
                <div class="meta-item">
                  <span class="meta-label">Enforcement</span>
                  <span class="meta-val font-semibold">Strict BOLA</span>
                </div>
                <div class="meta-item">
                  <span class="meta-label">Quarantined</span>
                  <span class="meta-val font-semibold">3 Entities</span>
                </div>
                <div class="meta-item">
                  <span class="meta-label">Last Trigger</span>
                  <span class="meta-val font-semibold">2 min ago</span>
                </div>
              </div>
            </div>

            <!-- White Card: Security Mesh & Sensors Integration -->
            <div class="card-surface connect-agent-card">
              <div class="connect-card-header">
                <div class="connect-title-row">
                  <span class="terminal-prefix font-bold">&gt;_</span>
                  <span class="connect-title font-semibold">Security Mesh Sensors</span>
                </div>
                <a routerLink="/threat-graph" class="guide-link">Topology &rarr;</a>
              </div>
              <p class="connect-desc text-muted">
                Envoy API Gateway, Keycloak OIDC, Kafka event stream & graph intelligence active.
              </p>
              <div class="cli-snippet-box">
                <span class="cli-cmd mono font-semibold">$ aegis probe --verify-mesh</span>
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

        <!-- ROW 3: 3 Analytical Deep-Dive Cards (Breakdown, Heatmap Matrix, Gateway Latency) -->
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
                  <span class="item-stat mono font-bold">50%</span>
                </div>
              </div>

              <div class="breakdown-item">
                <div class="item-left">
                  <span class="item-dot dot-peach"></span>
                  <span class="item-name">Recon Probe</span>
                </div>
                <div class="item-right">
                  <span class="item-runs mono">{{ data.incidentsByCategory['RECON_PROBE'] || 1 }} alerts</span>
                  <span class="item-stat mono font-bold">25%</span>
                </div>
              </div>

              <div class="breakdown-item">
                <div class="item-left">
                  <span class="item-dot dot-dark"></span>
                  <span class="item-name">BFLA Escalation</span>
                </div>
                <div class="item-right">
                  <span class="item-runs mono">{{ data.incidentsByCategory['BFLA'] || 1 }} alerts</span>
                  <span class="item-stat mono font-bold">15%</span>
                </div>
              </div>

              <div class="breakdown-item">
                <div class="item-left">
                  <span class="item-dot dot-gray"></span>
                  <span class="item-name">Sybil Syndicate</span>
                </div>
                <div class="item-right">
                  <span class="item-runs mono">1 ring</span>
                  <span class="item-stat mono font-bold">10%</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Card 2: 7x24 Attack Activity Heatmap Matrix -->
          <div class="card-surface heatmap-card">
            <div class="panel-header-simple">
              <div class="header-text-group">
                <h3 class="panel-title-text">Threat Activity Matrix</h3>
                <p class="panel-subtitle-text text-muted">Detections by hour of day (UTC)</p>
              </div>
              <span class="badge-pill-outline">This week</span>
            </div>

            <!-- 7 Rows (Days) x 24 Columns (Hours) Heatmap Grid -->
            <div class="heatmap-container">
              <div class="heatmap-day-labels">
                <span>M</span><span>T</span><span>W</span><span>T</span><span>F</span><span>S</span><span>S</span>
              </div>
              <div class="heatmap-matrix-grid">
                <div *ngFor="let cell of heatmapCells" class="heat-cell" [ngClass]="cell.intensityClass" [title]="cell.title"></div>
              </div>
            </div>

            <!-- Heatmap Footer with Scale & Busiest Notice -->
            <div class="heatmap-footer-row">
              <div class="heatmap-legend">
                <span class="legend-text">Less</span>
                <span class="legend-box heat-0"></span>
                <span class="legend-box heat-1"></span>
                <span class="legend-box heat-2"></span>
                <span class="legend-box heat-3"></span>
                <span class="legend-box heat-4"></span>
                <span class="legend-text">More</span>
              </div>
              <div class="busiest-callout font-semibold">
                Busiest: Anomaly burst Wed, 14:00 UTC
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
                <span class="day-label font-bold text-orange">Thu</span>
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
                <h3 class="panel-title-text font-bold">Active Security Incidents ({{ data.recentIncidents.length }})</h3>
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
                    <td class="mono font-semibold">{{ inc.incidentFingerprint }}</td>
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
                    <td class="mono font-bold">{{ inc.eventCount }}</td>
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
    /* ==========================================================================
       EXECUTIVE SOC OVERVIEW DASHBOARD STYLES (MATCHING DESIGN REFERENCE ELEGANCE)
       ========================================================================== */
    .soc-page {
      padding: 24px 32px 48px;
      display: flex;
      flex-direction: column;
      gap: 20px;
      max-width: 1680px;
      margin: 0 auto;
      width: 100%;
      background: var(--bg-canvas);
      color: var(--text-primary);
      min-height: 100vh;
    }

    /* Top Header */
    .overview-header {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 24px;
      flex-wrap: wrap;
      padding-bottom: 8px;
    }

    .header-left {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .status-live-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: #F15722;
      font-family: var(--font-mono);
      text-transform: uppercase;
      margin-bottom: 2px;
    }

    .live-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #F15722;
      box-shadow: 0 0 8px #F15722;
    }

    .welcome-title {
      font-size: 26px;
      font-weight: 600;
      letter-spacing: -0.03em;
      margin: 0;
      color: var(--text-primary);
      line-height: 1.2;
    }

    .highlight-name {
      color: #F15722;
    }

    .welcome-subtitle {
      font-size: 13px;
      margin: 0;
      color: var(--text-muted);
      max-width: 760px;
    }

    .header-right-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .circle-action-btn {
      width: 36px;
      height: 36px;
      border-radius: 50%;
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      color: var(--text-secondary);
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      position: relative;
      transition: all 0.2s ease;
      box-shadow: 0 1px 2px rgba(0,0,0,0.03);
    }

    .circle-action-btn:hover {
      background: var(--bg-hover);
      color: var(--text-primary);
      border-color: var(--border-focus);
    }

    .notification-btn .active-dot {
      position: absolute;
      top: 8px;
      right: 8px;
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #F15722;
      box-shadow: 0 0 4px #F15722;
    }

    .time-dropdown-pill {
      display: flex;
      align-items: center;
      gap: 6px;
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 9999px;
      padding: 0 12px;
      height: 36px;
      color: var(--text-secondary);
      box-shadow: 0 1px 2px rgba(0,0,0,0.03);
    }

    .native-select {
      background: transparent;
      border: none;
      font-size: 12px;
      font-weight: 500;
      color: var(--text-primary);
      font-family: var(--font-sans);
      cursor: pointer;
      outline: none;
      padding-right: 4px;
    }

    .theme-toggle-pill {
      display: flex;
      align-items: center;
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 9999px;
      padding: 3px;
      height: 36px;
      box-shadow: 0 1px 2px rgba(0,0,0,0.03);
    }

    .theme-sub-btn {
      background: transparent;
      border: none;
      border-radius: 50%;
      width: 28px;
      height: 28px;
      display: flex;
      align-items: center;
      justify-content: center;
      color: var(--text-muted);
      cursor: pointer;
      transition: all 0.2s ease;
    }

    .theme-sub-btn.active {
      background: #18181B;
      color: #FFFFFF;
    }

    :root[data-theme='dark'] .theme-sub-btn.active {
      background: #FFFFFF;
      color: #09090B;
    }

    .btn-primary-orange {
      background: #F15722;
      color: #FFFFFF;
      border: none;
      border-radius: 9999px;
      height: 36px;
      padding: 0 18px;
      font-size: 13px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      text-decoration: none;
      cursor: pointer;
      box-shadow: 0 2px 6px rgba(241, 87, 34, 0.25);
      transition: transform 0.15s ease, background 0.15s ease;
    }

    .btn-primary-orange:hover {
      background: #D83B09;
      transform: translateY(-1px);
    }

    .plus-icon {
      font-size: 16px;
      font-weight: 400;
      line-height: 1;
    }

    /* Dashboard Body Layout */
    .dashboard-body {
      display: flex;
      flex-direction: column;
      gap: 20px;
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
      border-radius: 16px;
      padding: 18px 20px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      min-height: 125px;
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
      padding: 4px 10px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.04em;
      width: fit-content;
      backdrop-filter: blur(4px);
    }

    .hero-metric-val {
      font-size: 26px;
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
      width: 26px;
      height: 26px;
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
      font-weight: 500;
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
      font-weight: 600;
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
      border-radius: 16px;
      padding: 22px;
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

    .section-title {
      font-size: 16px;
      font-weight: 600;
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
      font-size: 26px;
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
      font-weight: 600;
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
      font-weight: 600;
      padding: 4px 8px;
      color: var(--text-muted);
      cursor: pointer;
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
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 6px;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);
      pointer-events: none;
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

    /* Right Stack */
    .right-stack-col {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .dark-key-card {
      background: #141416;
      color: #FAFAFA;
      border-radius: 16px;
      padding: 20px;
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
      font-weight: 600;
      color: #FFFFFF;
    }

    .badge-status-green {
      font-size: 10px;
      font-weight: 700;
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
      font-weight: 600;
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
      font-size: 14px;
    }

    .connect-title {
      font-size: 13px;
      color: var(--text-primary);
    }

    .guide-link {
      font-size: 11px;
      font-weight: 600;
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
      margin-bottom: 14px;
    }

    .panel-title-text {
      font-size: 14px;
      font-weight: 600;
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
      margin-bottom: 16px;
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

    /* Heatmap Matrix (7x24) */
    .badge-pill-outline {
      font-size: 10px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 9999px;
      border: 1px solid var(--border-default);
      color: var(--text-secondary);
    }

    .heatmap-container {
      display: flex;
      gap: 6px;
      align-items: stretch;
      margin-bottom: 12px;
    }

    .heatmap-day-labels {
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      font-size: 9px;
      font-weight: 600;
      color: var(--text-muted);
      padding: 1px 0;
    }

    .heatmap-matrix-grid {
      display: grid;
      grid-template-columns: repeat(24, 1fr);
      grid-template-rows: repeat(7, 1fr);
      gap: 3px;
      width: 100%;
    }

    .heat-cell {
      aspect-ratio: 1;
      border-radius: 2px;
      transition: transform 0.15s ease;
    }

    .heat-cell:hover {
      transform: scale(1.3);
      outline: 1px solid var(--text-primary);
    }

    .heat-0 { background: var(--bg-hover); }
    .heat-1 { background: #FFEDD5; }
    .heat-2 { background: #FED7AA; }
    .heat-3 { background: #FB923C; }
    .heat-4 { background: #EA580C; }

    :root[data-theme='dark'] .heat-0 { background: #27272A; }
    :root[data-theme='dark'] .heat-1 { background: #7C2D12; }
    :root[data-theme='dark'] .heat-2 { background: #9A3412; }
    :root[data-theme='dark'] .heat-3 { background: #C2410C; }
    :root[data-theme='dark'] .heat-4 { background: #F15722; }

    .heatmap-footer-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 10px;
      padding-top: 4px;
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
      font-weight: 600;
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
      gap: 20px;
    }

    .quick-nav-bar {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border-subtle);
    }

    .quick-nav-label {
      font-size: 11px;
      font-weight: 700;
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
      padding: 5px 12px;
      font-size: 12px;
      font-weight: 500;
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
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      padding: 8px 12px;
      border-bottom: 1px solid var(--border-default);
    }

    .modern-table td {
      padding: 10px 12px;
      border-bottom: 1px solid var(--border-subtle);
      color: var(--text-primary);
    }

    .modern-table tr:hover td {
      background: var(--bg-hover);
    }

    .category-tag {
      font-size: 11px;
      font-weight: 600;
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
        padding: 16px;
      }
      .kpi-strip {
        grid-template-columns: 1fr;
      }
      .header-right-actions {
        width: 100%;
        justify-content: flex-start;
      }
    }
  `]
})
export class OverviewComponent implements OnInit {
  private readonly api = inject(SecurityApiService);
  readonly theme = inject(ThemeService);
  readonly auth = inject(AuthService);

  readonly selectedWindow = signal<number>(24);
  readonly loading = signal<boolean>(true);
  readonly overview = signal<SecurityOverview | null>(null);
  readonly error = signal<ProblemDetail | null>(null);

  readonly timeRange = signal<string>('24h');
  readonly tokenCopied = signal<boolean>(false);

  // 7x24 Matrix of 168 cells with realistic threat distribution
  readonly heatmapCells: { intensityClass: string; title: string }[] = [];

  constructor() {
    this.generateHeatmapCells();
  }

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
      this.loadOverview();
    }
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

  private generateHeatmapCells(): void {
    const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    for (let dayIdx = 0; dayIdx < 7; dayIdx++) {
      for (let hour = 0; hour < 24; hour++) {
        let intensity = 0;
        // Peak attack simulations on Wed/Thu afternoons
        if (dayIdx === 2 && hour >= 13 && hour <= 16) {
          intensity = 4;
        } else if (dayIdx === 3 && hour >= 14 && hour <= 18) {
          intensity = 3;
        } else if (hour >= 10 && hour <= 19 && dayIdx < 5) {
          intensity = (hour + dayIdx) % 3 + 1;
        } else if (Math.random() > 0.6) {
          intensity = 1;
        }

        const intensityClass = `heat-${intensity}`;
        const title = `${days[dayIdx]} ${hour.toString().padStart(2, '0')}:00 UTC - ${intensity * 4 + 2} detections`;
        this.heatmapCells.push({ intensityClass, title });
      }
    }
  }
}
