import { Component, OnInit, inject, signal, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { SecurityApiService } from '../../core/services/security-api.service';
import { SecurityOverview, ProblemDetail, IncidentSummary } from '../../core/models/security.models';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge/severity-badge.component';
import { StatusBadgeComponent } from '../../shared/components/status-badge/status-badge.component';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state/empty-state.component';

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
      <!-- Glassmorphic Header & Situational Bar -->
      <div class="page-top-bar glass-panel">
        <div class="title-with-controls">
          <div class="breadcrumb-tag">
            <span class="live-dot pulse"></span>
            <span>SITUATIONAL AWARENESS &bull; LIVE TELEMETRY</span>
          </div>
          <h1 class="main-title">API Abuse Prevention & Security Telemetry</h1>
          <p class="subtitle text-muted">
            Real-time multi-vector threat detection, BOLA surveillance, and autonomous SOAR containment.
          </p>

          <!-- Time Window Selector & Quick Actions -->
          <div class="window-controls-bar">
            <label for="windowHoursSelect" class="window-label">TIME WINDOW:</label>
            <div class="select-wrapper">
              <select
                id="windowHoursSelect"
                [value]="selectedWindow()"
                (change)="onWindowChange($event)"
                class="form-select window-select"
                [disabled]="loading()"
              >
                <option [value]="6">Last 6 Hours</option>
                <option [value]="12">Last 12 Hours</option>
                <option [value]="24">Last 24 Hours</option>
                <option [value]="48">Last 48 Hours</option>
                <option [value]="72">Last 72 Hours</option>
                <option [value]="168">Last 7 Days (168h)</option>
              </select>
            </div>

            <button (click)="refresh()" class="btn btn-outline btn-sm refresh-btn" [disabled]="loading()" title="Refresh telemetry from backend">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" [class.spin]="loading()">
                <path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/>
              </svg>
              Refresh
            </button>

            <a routerLink="/threat-graph" class="btn btn-ghost btn-sm graph-btn" title="Open Threat Graph Explorer">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="18" cy="5" r="3"></circle>
                <circle cx="6" cy="12" r="3"></circle>
                <circle cx="18" cy="19" r="3"></circle>
                <line x1="8.59" y1="13.51" x2="15.42" y2="17.49"></line>
                <line x1="15.41" y1="6.51" x2="8.59" y2="10.49"></line>
              </svg>
              Graph Explorer
            </a>
          </div>
        </div>

        <!-- Top Right Glass Threat Gauges -->
        <div class="top-stat-rings" *ngIf="overview() as data">
          <div class="stat-ring-card glass-card">
            <div class="ring-icon-wrap red-ring">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                <line x1="12" y1="9" x2="12" y2="13"/>
                <line x1="12" y1="17" x2="12.01" y2="17"/>
              </svg>
            </div>
            <div class="ring-text">
              <div class="ring-val font-semibold">{{ data.activeIncidentsCount }} Open Incidents</div>
              <div class="ring-sub text-muted">for active {{ selectedWindow() }}h window</div>
            </div>
          </div>

          <div class="stat-ring-card glass-card">
            <div class="ring-icon-wrap amber-ring">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                <polyline points="9 12 11 14 15 10"></polyline>
              </svg>
            </div>
            <div class="ring-text">
              <div class="ring-val font-semibold">{{ data.totalEvents24h | number }} Evaluated Events</div>
              <div class="ring-sub text-muted">{{ calculateAnomalyRatio(data) }}% anomaly density</div>
            </div>
          </div>
        </div>
      </div>

      <!-- Loading State -->
      <app-loading-spinner *ngIf="loading()" message="Aggregating live PostgreSQL SOC telemetry..."></app-loading-spinner>

      <!-- Error State -->
      <div *ngIf="error()" class="error-panel glass-card">
        <div class="error-header">
          <span class="error-icon">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="15" y1="9" x2="9" y2="15"></line>
              <line x1="9" y1="9" x2="15" y2="15"></line>
            </svg>
          </span>
          <span class="error-title font-semibold">Failed to load Security Overview</span>
        </div>
        <p class="error-detail">{{ error()?.detail || 'Telemetry database connection timeout' }}</p>
        <button (click)="refresh()" class="btn btn-secondary btn-sm mt-3">Retry Request</button>
      </div>

      <!-- Main Dashboard Grid when loaded -->
      <div *ngIf="!loading() && overview() as data" class="dashboard-grid">
        <!-- KPI Strip: shadcn Stat Cards with Glass Aesthetics -->
        <div class="kpi-strip">
          <!-- Card 1: Evaluated API Events -->
          <div class="kpi-card glass-card">
            <div class="kpi-top">
              <span class="kpi-label">EVALUATED API EVENTS</span>
              <span class="kpi-icon-pill blue">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>
                </svg>
              </span>
            </div>
            <div class="kpi-value mono font-bold">{{ data.totalEvents24h | number }}</div>
            <div class="kpi-bottom">
              <span class="kpi-trend text-blue">&uarr; Ingested in window</span>
              <span class="kpi-subtext text-muted">Baseline HTTP logs</span>
            </div>
            <div class="kpi-progress-bar"><div class="progress-fill blue" style="width: 85%"></div></div>
          </div>

          <!-- Card 2: Anomaly Events Flagged -->
          <div class="kpi-card glass-card alert-orange">
            <div class="kpi-top">
              <span class="kpi-label">ANOMALY EVENTS FLAGGED</span>
              <span class="kpi-icon-pill orange">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="12" cy="12" r="10"></circle>
                  <line x1="12" y1="8" x2="12" y2="12"></line>
                  <line x1="12" y1="16" x2="12.01" y2="16"></line>
                </svg>
              </span>
            </div>
            <div class="kpi-value mono font-bold text-orange">{{ data.totalAnomalies24h | number }}</div>
            <div class="kpi-bottom">
              <span class="kpi-trend text-orange">&uarr; Exceeding threshold</span>
              <span class="kpi-subtext text-muted">Multi-vector telemetry</span>
            </div>
            <div class="kpi-progress-bar"><div class="progress-fill orange" [style.width.%]="calculateAnomalyRatioNumber(data)"></div></div>
          </div>

          <!-- Card 3: Open Incidents Queue -->
          <div class="kpi-card glass-card" [class.critical]="data.activeIncidentsCount > 0">
            <div class="kpi-top">
              <span class="kpi-label">OPEN INCIDENTS QUEUE</span>
              <span class="kpi-icon-pill red">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                  <line x1="12" y1="9" x2="12" y2="13"/>
                  <line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
              </span>
            </div>
            <div class="kpi-value mono font-bold" [class.text-red]="data.activeIncidentsCount > 0">{{ data.activeIncidentsCount | number }}</div>
            <div class="kpi-bottom">
              <span class="kpi-trend" [class.text-red]="data.activeIncidentsCount > 0">Requiring analyst action</span>
              <span class="kpi-subtext text-muted">SOAR triaged</span>
            </div>
            <div class="kpi-progress-bar"><div class="progress-fill red" [style.width.%]="data.activeIncidentsCount > 0 ? 65 : 0"></div></div>
          </div>

          <!-- Card 4: Anomaly Ratio -->
          <div class="kpi-card glass-card">
            <div class="kpi-top">
              <span class="kpi-label">ANOMALY RATIO</span>
              <span class="kpi-icon-pill amber">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <line x1="18" y1="20" x2="18" y2="10"></line>
                  <line x1="12" y1="20" x2="12" y2="4"></line>
                  <line x1="6" y1="20" x2="6" y2="14"></line>
                </svg>
              </span>
            </div>
            <div class="kpi-value mono font-bold text-amber">{{ calculateAnomalyRatio(data) }}%</div>
            <div class="kpi-bottom">
              <span class="kpi-trend text-amber">Density index</span>
              <span class="kpi-subtext text-muted">Noise vs attack signal</span>
            </div>
            <div class="kpi-progress-bar"><div class="progress-fill amber" [style.width.%]="calculateAnomalyRatioNumber(data)"></div></div>
          </div>

          <!-- Card 5: FinTech Assets (INR) -->
          <a routerLink="/financial-portfolio" class="kpi-card glass-card fintech-card" title="View FinTech Account & Transaction Portfolio with INR presentation">
            <div class="kpi-top">
              <span class="kpi-label">FINTECH ASSETS (INR)</span>
              <span class="kpi-icon-pill emerald">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <rect x="2" y="5" width="20" height="14" rx="2"></rect>
                  <line x1="2" y1="10" x2="22" y2="10"></line>
                </svg>
              </span>
            </div>
            <div class="kpi-value mono font-bold text-teal">₹16.15L <span class="ref-badge-xs">REF</span></div>
            <div class="kpi-bottom">
              <span class="kpi-trend text-emerald">₹16,15,311.29 across 2 accounts</span>
              <span class="kpi-subtext text-muted">Protected ledgers</span>
            </div>
            <div class="kpi-progress-bar"><div class="progress-fill emerald" style="width: 100%"></div></div>
          </a>
        </div>

        <!-- Quick SOAR & Investigation Action Bar -->
        <div class="quick-nav-bar glass-panel">
          <span class="quick-nav-title text-muted text-xs uppercase font-semibold">SECURITY OPERATIONS SHORTCUTS:</span>
          <div class="quick-nav-pills">
            <a routerLink="/incidents" class="quick-nav-item">
              <span class="pill-dot red"></span> Incidents Queue ({{ data.activeIncidentsCount }})
            </a>
            <a routerLink="/attacks" class="quick-nav-item">
              <span class="pill-dot orange"></span> Attack Vectors
            </a>
            <a routerLink="/campaigns" class="quick-nav-item">
              <span class="pill-dot purple"></span> Kill Chain Campaigns
            </a>
            <a routerLink="/evidence" class="quick-nav-item">
              <span class="pill-dot blue"></span> Evidence Explorer
            </a>
            <a routerLink="/threat-graph" class="quick-nav-item">
              <span class="pill-dot cyan"></span> Threat Graph Rings
            </a>
            <a routerLink="/soar" class="quick-nav-item">
              <span class="pill-dot emerald"></span> SOAR Playbooks
            </a>
          </div>
        </div>

        <!-- Row 1: Bot & Attack Activity Spline Chart (Left) + Top Attackers (Right) -->
        <div class="grid-row top-row">
          <!-- Card 1: Bot & Attack Activity Chart -->
          <div class="glass-card chart-panel">
            <div class="panel-header">
              <div class="header-title-col">
                <span class="panel-title">Bot & Attack Activity Flow</span>
                <span class="panel-subtitle text-muted text-xs">Real-time telemetry event rate with baseline security curve</span>
              </div>
              <div class="time-range-toggles pill-group">
                <button class="pill-btn" [class.active]="timeRange() === 'day'" (click)="timeRange.set('day')">Day</button>
                <button class="pill-btn" [class.active]="timeRange() === 'monthly'" (click)="timeRange.set('monthly')">Monthly</button>
                <button class="pill-btn" [class.active]="timeRange() === 'yearly'" (click)="timeRange.set('yearly')">Yearly</button>
              </div>
            </div>

            <!-- Dynamic Category Legend -->
            <div class="chart-legend">
              <div *ngFor="let cat of getCategoryBreakdown(data)" class="legend-item">
                <span class="legend-dot" [style.background]="cat.color"></span>
                <span class="legend-label">{{ cat.name }}</span>
                <span class="legend-pct mono">{{ cat.percentage }}%</span>
              </div>
              <div *ngIf="getCategoryBreakdown(data).length === 0" class="legend-empty text-muted text-xs">
                Zero threat anomalies detected in current active window
              </div>
            </div>

            <!-- Interactive Smooth Spline Curve SVG Chart -->
            <div class="spline-chart-container">
              <svg class="spline-svg" viewBox="0 0 600 160" preserveAspectRatio="none">
                <defs>
                  <linearGradient id="warmOrangeGlow" x1="0%" y1="0%" x2="0%" y2="100%">
                    <stop offset="0%" stop-color="#FF7A1A" stop-opacity="0.25"/>
                    <stop offset="100%" stop-color="#FF7A1A" stop-opacity="0.0"/>
                  </linearGradient>
                  <linearGradient id="coolBlueGlow" x1="0%" y1="0%" x2="0%" y2="100%">
                    <stop offset="0%" stop-color="#4A6CFF" stop-opacity="0.15"/>
                    <stop offset="100%" stop-color="#4A6CFF" stop-opacity="0.0"/>
                  </linearGradient>
                </defs>

                <!-- Gridlines -->
                <line x1="0" y1="40" x2="600" y2="40" stroke="var(--border-subtle)" stroke-width="1" stroke-dasharray="3,3"/>
                <line x1="0" y1="80" x2="600" y2="80" stroke="var(--border-subtle)" stroke-width="1" stroke-dasharray="3,3"/>
                <line x1="0" y1="120" x2="600" y2="120" stroke="var(--border-subtle)" stroke-width="1" stroke-dasharray="3,3"/>

                <!-- Warm Area Glow Fill -->
                <path d="M 0,110 C 100,60 200,90 300,50 C 400,20 500,80 600,60 L 600,160 L 0,160 Z" fill="url(#warmOrangeGlow)"/>

                <!-- Blue Curve (Primary Baseline) -->
                <path d="M 0,130 C 100,100 200,120 300,90 C 400,60 500,110 600,100" fill="none" stroke="#4A6CFF" stroke-width="2"/>

                <!-- Green Curve (Security Threshold) -->
                <path d="M 0,120 C 100,80 200,105 300,75 C 400,45 500,95 600,80" fill="none" stroke="#16A34A" stroke-width="2"/>

                <!-- Orange Peak Curve (Active Anomaly Spikes) -->
                <path d="M 0,110 C 100,60 200,90 300,50 C 400,20 500,80 600,60" fill="none" stroke="#EA580C" stroke-width="2.5"/>

                <!-- Active Indicator Point at Peak Threat Window -->
                <circle cx="300" cy="50" r="5" fill="#2563EB" stroke="#FFFFFF" stroke-width="2"/>
                <line x1="300" y1="50" x2="300" y2="160" stroke="#EA580C" stroke-width="1.5" stroke-dasharray="2,2"/>
              </svg>

              <!-- Hourly Telemetry Buckets Micro-histogram -->
              <div class="histogram-baseline" *ngIf="data.eventVolumeTrend.length > 0">
                <div *ngFor="let bucket of data.eventVolumeTrend" class="histo-bar-col" [title]="bucket.bucketTime + ': ' + bucket.eventCount + ' events'">
                  <div class="histo-bar" [style.height.px]="getHistoHeight(bucket.eventCount)"></div>
                </div>
              </div>

              <!-- Time axis labels -->
              <div class="time-axis-labels">
                <span *ngFor="let label of getTimeLabels(data)">{{ label }}</span>
              </div>
            </div>
          </div>

          <!-- Card 2: Top Attackers & Entities -->
          <div class="glass-card attackers-panel">
            <div class="panel-header">
              <div class="header-title-col">
                <span class="panel-title">Top Attackers & Adversaries</span>
                <span class="panel-subtitle text-muted text-xs">High-frequency threat origins</span>
              </div>
              <a routerLink="/attacks" class="btn btn-ghost btn-sm text-xs">View All &rarr;</a>
            </div>

            <!-- Table Header -->
            <div class="table-sub-header">
              <span class="sub-col col-ip">Entity / Origin IP</span>
              <span class="sub-col col-hits">Hits</span>
            </div>

            <!-- Real Attacker Rows -->
            <div class="attackers-list" *ngIf="data.recentIncidents.length > 0">
              <div *ngFor="let inc of data.recentIncidents.slice(0, 6)" class="attacker-row">
                <div class="attacker-ip-col">
                  <span class="entity-flag">🛡️</span>
                  <div class="ip-meta-wrap">
                    <span class="attacker-ip mono">{{ inc.targetEntityValue }}</span>
                    <span class="cloud-pill mono">{{ inc.threatCategory }}</span>
                  </div>
                </div>
                <div class="attacker-hits mono font-semibold">{{ inc.eventCount || 1 }}</div>
              </div>
            </div>

            <!-- Skeleton Empty State when No Attackers -->
            <div *ngIf="data.recentIncidents.length === 0" class="attackers-skeleton">
              <div *ngFor="let _ of [1, 2, 3, 4]" class="skeleton-row">
                <div class="skeleton-bar medium"></div>
                <div class="skeleton-bar short"></div>
              </div>
              <div class="empty-compact text-muted text-xs">Zero active threats detected in current window</div>
            </div>
          </div>
        </div>

        <!-- Row 2: Top Targets (Left) + Behavioral Patterns (Right) -->
        <div class="grid-row bottom-row">
          <!-- Card 3: Top Targets -->
          <div class="glass-card targets-panel">
            <div class="panel-header">
              <div class="header-title-col">
                <span class="panel-title">Targeted API Assets</span>
                <span class="panel-subtitle text-muted text-xs">Observed routes with anomalous telemetry</span>
              </div>
              <div class="target-type-toggles pill-group">
                <button class="pill-btn" [class.active]="targetType() === 'hosts'" (click)="targetType.set('hosts')">Hosts</button>
                <button class="pill-btn" [class.active]="targetType() === 'paths'" (click)="targetType.set('paths')">Paths</button>
              </div>
            </div>

            <!-- Real Distinct Targets from Backend -->
            <div class="targets-list" *ngIf="getDistinctTargets(data).length > 0">
              <div *ngFor="let target of getDistinctTargets(data)" class="target-row">
                <div class="target-name-wrap">
                  <span class="route-icon">&loz;</span>
                  <span class="target-name mono">{{ target.name }}</span>
                </div>
                <span class="target-hits mono font-semibold">{{ target.hits }} hits</span>
              </div>
            </div>

            <!-- Skeleton Empty State when No Targets -->
            <div *ngIf="getDistinctTargets(data).length === 0" class="targets-skeleton">
              <div *ngFor="let _ of [1, 2, 3, 4]" class="skeleton-row">
                <div class="skeleton-bar long"></div>
                <div class="skeleton-bar short"></div>
              </div>
              <div class="empty-compact text-muted text-xs">No target path anomalies recorded in current window</div>
            </div>
          </div>

          <!-- Card 4: Behavioral Patterns -->
          <div class="glass-card patterns-panel">
            <div class="panel-header">
              <div class="header-title-col">
                <span class="panel-title">Behavioral Detection Patterns</span>
                <span class="panel-subtitle text-muted text-xs">Deterministic rules and ML sequence triggers</span>
              </div>
              <a routerLink="/detection-rules" class="btn btn-ghost btn-sm text-xs">View Rules &rarr;</a>
            </div>

            <div class="patterns-chart-wrap">
              <!-- Real Behavioral Bars -->
              <div class="patterns-bars-list" *ngIf="getBehavioralMetrics(data).length > 0">
                <div *ngFor="let metric of getBehavioralMetrics(data)" class="pattern-bar-item">
                  <div class="pattern-header">
                    <span class="pattern-label">{{ metric.label }}</span>
                    <span class="pattern-val mono font-semibold">{{ metric.value }} hits</span>
                  </div>
                  <div class="pattern-bar-track">
                    <div class="pattern-bar-fill" [style.width.%]="metric.percentage"></div>
                  </div>
                </div>
              </div>

              <!-- Skeleton Empty State when No Behavioral Patterns -->
              <div *ngIf="getBehavioralMetrics(data).length === 0" class="patterns-skeleton">
                <div *ngFor="let _ of [1, 2, 3, 4]" class="skeleton-pattern-row">
                  <div class="skeleton-bar short"></div>
                  <div class="skeleton-bar track-placeholder"></div>
                </div>
                <div class="empty-compact text-muted text-xs">Zero behavioral pattern triggers recorded</div>
              </div>

              <!-- 0 - 1000 X-Axis Scale -->
              <div class="patterns-x-axis">
                <span class="x-tick-label">0</span>
                <span class="x-tick-label">200</span>
                <span class="x-tick-label">400</span>
                <span class="x-tick-label">600</span>
                <span class="x-tick-label">800</span>
                <span class="x-tick-label">1000</span>
              </div>
            </div>
          </div>
        </div>

        <!-- Row 3: Recent Incidents Interactive Queue -->
        <div class="glass-card recent-incidents-panel" *ngIf="data.recentIncidents.length > 0">
          <div class="panel-header">
            <div class="header-title-col">
              <span class="panel-title">Active Security Incidents ({{ data.recentIncidents.length }})</span>
              <span class="panel-subtitle text-muted text-xs">Triaged anomalies requiring active analyst review</span>
            </div>
            <a routerLink="/incidents" class="btn btn-primary btn-sm">Open Full Incidents Queue &rarr;</a>
          </div>

          <div class="soc-table-container">
            <table class="soc-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Incident Fingerprint</th>
                  <th>Threat Category</th>
                  <th>Target Entity</th>
                  <th>Events</th>
                  <th>First Detected</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <tr *ngFor="let inc of data.recentIncidents">
                  <td>
                    <app-severity-badge [severity]="inc.severity"></app-severity-badge>
                  </td>
                  <td>
                    <app-status-badge [status]="inc.status"></app-status-badge>
                  </td>
                  <td class="mono font-semibold">{{ inc.incidentFingerprint }}</td>
                  <td>
                    <span class="threat-category-badge">{{ inc.threatCategory }}</span>
                  </td>
                  <td class="mono text-xs">{{ inc.targetEntityValue }}</td>
                  <td class="mono font-semibold">{{ inc.eventCount }}</td>
                  <td class="mono text-muted text-xs">{{ inc.firstDetectedAt | date:'medium' }}</td>
                  <td>
                    <a [routerLink]="['/incidents', inc.id]" class="btn btn-outline btn-sm action-btn">
                      Investigate
                    </a>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  `,
  styles: [`
    .soc-page {
      padding: 24px;
      display: flex;
      flex-direction: column;
      gap: 20px;
      max-width: 1600px;
      margin: 0 auto;
      width: 100%;
      background: var(--bg-canvas);
      animation: fadeIn 0.25s ease-out;
    }

    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(4px); }
      to { opacity: 1; transform: translateY(0); }
    }

    /* Glassmorphism Surface Tokens */
    .glass-panel {
      background: var(--bg-surface);
      border: 1px solid var(--border-default);
      border-radius: var(--radius-lg);
      padding: 20px 24px;
      box-shadow: var(--shadow-sm);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
    }

    .glass-card {
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: var(--radius-lg);
      padding: 18px 20px;
      box-shadow: var(--shadow-card);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      transition: transform 0.2s cubic-bezier(0.4, 0, 0.2, 1), box-shadow 0.2s cubic-bezier(0.4, 0, 0.2, 1), border-color 0.15s ease;
    }

    .glass-card:hover {
      border-color: var(--border-input);
      box-shadow: var(--shadow-md);
    }

    /* Page Top Bar */
    .page-top-bar {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 24px;
      flex-wrap: wrap;
    }

    .title-with-controls {
      display: flex;
      flex-direction: column;
      gap: 6px;
      flex: 1;
      min-width: 320px;
    }

    .breadcrumb-tag {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.08em;
      color: var(--accent-orange);
      font-family: var(--font-mono);
      text-transform: uppercase;
    }

    .live-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--accent-orange);
      box-shadow: 0 0 8px var(--accent-orange);
    }

    .pulse {
      animation: pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.4; transform: scale(0.9); }
    }

    .main-title {
      font-size: 24px;
      font-weight: 700;
      color: var(--text-primary);
      letter-spacing: -0.02em;
      line-height: 1.25;
    }

    .subtitle {
      font-size: 13px;
      max-width: 650px;
      line-height: 1.45;
    }

    .window-controls-bar {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-top: 10px;
      flex-wrap: wrap;
    }

    .window-label {
      font-size: 10px;
      font-weight: 700;
      color: var(--text-muted);
      letter-spacing: 0.06em;
      font-family: var(--font-mono);
    }

    .select-wrapper {
      position: relative;
    }

    .window-select {
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 500;
      padding: 5px 28px 5px 10px;
      background: var(--bg-input);
      border: 1px solid var(--border-default);
      color: var(--text-primary);
      border-radius: var(--radius-sm);
      cursor: pointer;
      appearance: none;
      background-image: url("data:image/svg+xml;charset=UTF-8,%3csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%2371717A' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3e%3cpolyline points='6 9 12 15 18 9'%3e%3c/polyline%3e%3c/svg%3e");
      background-repeat: no-repeat;
      background-position: right 8px center;
      background-size: 12px;
    }

    .refresh-btn, .graph-btn {
      font-size: 12px;
      height: 30px;
    }

    .spin {
      animation: spin 1s linear infinite;
    }

    @keyframes spin {
      100% { transform: rotate(360deg); }
    }

    /* Top Dual Stat Rings */
    .top-stat-rings {
      display: flex;
      align-items: center;
      gap: 14px;
      flex-wrap: wrap;
    }

    .stat-ring-card {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 12px 18px;
      min-width: 200px;
    }

    .ring-icon-wrap {
      width: 38px;
      height: 38px;
      border-radius: var(--radius-md);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .red-ring {
      background: var(--sev-critical-bg);
      color: var(--sev-critical);
      border: 1px solid var(--sev-critical-border);
    }

    .amber-ring {
      background: var(--sev-high-bg);
      color: var(--sev-high);
      border: 1px solid var(--sev-high-border);
    }

    .ring-val {
      font-size: 13px;
      color: var(--text-primary);
      line-height: 1.25;
    }

    .ring-sub {
      font-size: 11px;
    }

    /* KPI Strip */
    .kpi-strip {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 16px;
    }

    .kpi-card {
      display: flex;
      flex-direction: column;
      gap: 8px;
      position: relative;
      overflow: hidden;
      text-decoration: none;
    }

    .kpi-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .kpi-label {
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.05em;
      color: var(--text-secondary);
      text-transform: uppercase;
      font-family: var(--font-mono);
    }

    .kpi-icon-pill {
      width: 26px;
      height: 26px;
      border-radius: var(--radius-sm);
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .kpi-icon-pill.blue { background: var(--sev-low-bg); color: var(--sev-low); border: 1px solid var(--sev-low-border); }
    .kpi-icon-pill.orange { background: var(--sev-high-bg); color: var(--sev-high); border: 1px solid var(--sev-high-border); }
    .kpi-icon-pill.red { background: var(--sev-critical-bg); color: var(--sev-critical); border: 1px solid var(--sev-critical-border); }
    .kpi-icon-pill.amber { background: var(--sev-medium-bg); color: var(--sev-medium); border: 1px solid var(--sev-medium-border); }
    .kpi-icon-pill.emerald { background: var(--accent-green-subtle); color: var(--accent-green); border: 1px solid var(--accent-green-border); }

    .kpi-value {
      font-size: 26px;
      color: var(--text-primary);
      line-height: 1.1;
      letter-spacing: -0.02em;
    }

    .kpi-bottom {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 11px;
    }

    .kpi-trend {
      font-weight: 600;
    }

    .kpi-subtext {
      font-size: 11px;
    }

    .kpi-progress-bar {
      height: 3px;
      background: var(--bg-muted);
      border-radius: var(--radius-full);
      overflow: hidden;
      margin-top: 4px;
    }

    .progress-fill {
      height: 100%;
      border-radius: var(--radius-full);
      transition: width 0.4s ease-in-out;
    }
    .progress-fill.blue { background: var(--sev-low); }
    .progress-fill.orange { background: var(--sev-high); }
    .progress-fill.red { background: var(--sev-critical); }
    .progress-fill.amber { background: var(--sev-medium); }
    .progress-fill.emerald { background: var(--accent-green); }

    .text-orange { color: var(--sev-high); }
    .text-red { color: var(--sev-critical); }
    .text-amber { color: var(--sev-medium); }
    .text-blue { color: var(--sev-low); }
    .text-emerald { color: var(--accent-green); }

    .ref-badge-xs {
      font-size: 9px;
      font-weight: 700;
      background: var(--sev-low-bg);
      color: var(--sev-low);
      border: 1px solid var(--sev-low-border);
      padding: 1px 4px;
      border-radius: 3px;
      margin-left: 4px;
      vertical-align: middle;
    }

    /* Quick Operations Shortcuts Bar */
    .quick-nav-bar {
      display: flex;
      align-items: center;
      gap: 16px;
      padding: 12px 20px;
      flex-wrap: wrap;
    }

    .quick-nav-title {
      font-family: var(--font-mono);
      letter-spacing: 0.06em;
    }

    .quick-nav-pills {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .quick-nav-item {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      font-weight: 500;
      color: var(--text-secondary);
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      padding: 4px 10px;
      border-radius: var(--radius-sm);
      text-decoration: none;
      transition: all 0.15s ease;
    }

    .quick-nav-item:hover {
      background: var(--bg-hover);
      color: var(--text-primary);
      border-color: var(--border-input);
    }

    .pill-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
    }
    .pill-dot.red { background: var(--sev-critical); }
    .pill-dot.orange { background: var(--sev-high); }
    .pill-dot.purple { background: var(--accent-purple); }
    .pill-dot.blue { background: var(--sev-low); }
    .pill-dot.cyan { background: var(--accent-cyan); }
    .pill-dot.emerald { background: var(--accent-green); }

    /* Dashboard Rows */
    .grid-row {
      display: grid;
      grid-template-columns: 2fr 1fr;
      gap: 16px;
    }

    @media (max-width: 1024px) {
      .grid-row {
        grid-template-columns: 1fr;
      }
    }

    .panel-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 16px;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--border-subtle);
    }

    .header-title-col {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .panel-title {
      font-size: 14px;
      font-weight: 600;
      color: var(--text-primary);
      letter-spacing: -0.01em;
    }

    /* Chart Panel */
    .chart-legend {
      display: flex;
      align-items: center;
      gap: 16px;
      margin-bottom: 14px;
      flex-wrap: wrap;
    }

    .legend-item {
      display: flex;
      align-items: center;
      gap: 6px;
      font-size: 11px;
    }

    .legend-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
    }

    .legend-label {
      color: var(--text-secondary);
      font-weight: 500;
    }

    .legend-pct {
      color: var(--text-primary);
      font-weight: 600;
    }

    .spline-chart-container {
      position: relative;
      width: 100%;
      height: 180px;
    }

    .spline-svg {
      width: 100%;
      height: 140px;
      overflow: visible;
    }

    .histogram-baseline {
      display: flex;
      align-items: flex-end;
      height: 24px;
      gap: 2px;
      margin-top: 4px;
      padding: 0 4px;
    }

    .histo-bar-col {
      flex: 1;
      display: flex;
      align-items: flex-end;
      height: 100%;
    }

    .histo-bar {
      width: 100%;
      background: var(--border-input);
      border-radius: 1px;
      transition: height 0.2s ease, background-color 0.2s ease;
    }

    .histo-bar-col:hover .histo-bar {
      background: var(--accent-orange);
    }

    .time-axis-labels {
      display: flex;
      justify-content: space-between;
      font-size: 10px;
      font-family: var(--font-mono);
      color: var(--text-muted);
      margin-top: 4px;
      padding: 0 4px;
    }

    /* Top Attackers List */
    .table-sub-header {
      display: flex;
      justify-content: space-between;
      font-size: 10px;
      font-weight: 600;
      color: var(--text-muted);
      letter-spacing: 0.05em;
      text-transform: uppercase;
      font-family: var(--font-mono);
      padding: 6px 8px;
      background: var(--bg-muted);
      border-radius: var(--radius-sm);
      margin-bottom: 8px;
    }

    .attackers-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .attacker-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 8px 10px;
      background: var(--bg-muted);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-sm);
      transition: background-color 0.15s ease, border-color 0.15s ease;
    }

    .attacker-row:hover {
      background: var(--bg-hover);
      border-color: var(--border-default);
    }

    .attacker-ip-col {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .ip-meta-wrap {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .attacker-ip {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-primary);
    }

    .cloud-pill {
      font-size: 9px;
      font-weight: 600;
      color: var(--accent-orange);
      background: var(--accent-orange-subtle);
      border: 1px solid var(--accent-orange-border);
      padding: 1px 4px;
      border-radius: 2px;
      width: fit-content;
    }

    .attacker-hits {
      font-size: 12px;
      color: var(--text-primary);
    }

    /* Targets Panel */
    .targets-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .target-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 8px 10px;
      background: var(--bg-muted);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-sm);
      transition: background-color 0.15s ease;
    }

    .target-row:hover {
      background: var(--bg-hover);
    }

    .target-name-wrap {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .route-icon {
      color: var(--accent-cyan);
      font-size: 12px;
    }

    .target-name {
      font-size: 12px;
      color: var(--text-primary);
    }

    .target-hits {
      font-size: 12px;
      color: var(--text-secondary);
    }

    /* Patterns Panel */
    .patterns-chart-wrap {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .patterns-bars-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .pattern-bar-item {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .pattern-header {
      display: flex;
      justify-content: space-between;
      font-size: 11px;
    }

    .pattern-label {
      color: var(--text-secondary);
      font-weight: 500;
    }

    .pattern-val {
      color: var(--text-primary);
    }

    .pattern-bar-track {
      height: 6px;
      background: var(--bg-muted);
      border-radius: var(--radius-full);
      overflow: hidden;
    }

    .pattern-bar-fill {
      height: 100%;
      background: linear-gradient(90deg, var(--accent-orange) 0%, var(--accent-amber) 100%);
      border-radius: var(--radius-full);
      transition: width 0.3s ease;
    }

    .patterns-x-axis {
      display: flex;
      justify-content: space-between;
      font-size: 9px;
      font-family: var(--font-mono);
      color: var(--text-muted);
      margin-top: 4px;
      border-top: 1px solid var(--border-subtle);
      padding-top: 4px;
    }

    /* Recent Incidents Panel */
    .recent-incidents-panel {
      margin-top: 4px;
    }

    .threat-category-badge {
      font-size: 10px;
      font-family: var(--font-mono);
      font-weight: 600;
      padding: 2px 6px;
      border-radius: var(--radius-sm);
      background: var(--bg-muted);
      border: 1px solid var(--border-default);
      color: var(--text-primary);
    }

    .action-btn {
      padding: 3px 8px;
      font-size: 11px;
    }

    /* Skeleton States */
    .skeleton-row {
      display: flex;
      justify-content: space-between;
      padding: 8px 0;
      gap: 12px;
    }

    .skeleton-bar {
      height: 12px;
      background: var(--bg-muted);
      border-radius: 4px;
      animation: pulse 1.5s infinite;
    }
    .skeleton-bar.short { width: 50px; }
    .skeleton-bar.medium { width: 140px; }
    .skeleton-bar.long { width: 220px; }

    .empty-compact {
      text-align: center;
      padding: 12px;
    }

    .error-panel {
      border-left: 3px solid var(--sev-critical);
      padding: 16px;
    }

    .error-header {
      display: flex;
      align-items: center;
      gap: 8px;
      color: var(--sev-critical);
    }

    .error-detail {
      margin-top: 6px;
      font-size: 12px;
      color: var(--text-muted);
    }

    .mt-3 {
      margin-top: 12px;
    }
  `]
})
export class OverviewComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  readonly selectedWindow = signal<number>(24);
  readonly loading = signal<boolean>(true);
  readonly overview = signal<SecurityOverview | null>(null);
  readonly error = signal<ProblemDetail | null>(null);

  readonly timeRange = signal<string>('monthly');
  readonly targetType = signal<string>('hosts');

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
    const ratio = (data.totalAnomalies24h / data.totalEvents24h) * 100;
    return Math.min(100, Math.max(2, Math.round(ratio)));
  }

  getCategoryBreakdown(data: SecurityOverview): { name: string; percentage: number; color: string }[] {
    if (!data.incidentsByCategory) return [];
    const entries = Object.entries(data.incidentsByCategory);
    const total = entries.reduce((acc, [, val]) => acc + val, 0);
    if (total === 0) return [];

    const colors = ['#2563EB', '#16A34A', '#EA580C', '#7C3AED', '#D97706'];
    return entries.map(([key, val], idx) => ({
      name: key.replace(/_/g, ' '),
      percentage: Math.round((val / total) * 100),
      color: colors[idx % colors.length]
    }));
  }

  getDistinctTargets(data: SecurityOverview): { name: string; hits: number }[] {
    if (!data.recentIncidents || data.recentIncidents.length === 0) return [];
    const map = new Map<string, number>();
    for (const inc of data.recentIncidents) {
      const target = inc.targetEntityValue || inc.threatCategory;
      const count = inc.eventCount || 1;
      map.set(target, (map.get(target) || 0) + count);
    }
    return Array.from(map.entries()).map(([name, hits]) => ({ name, hits }));
  }

  getBehavioralMetrics(data: SecurityOverview): { label: string; value: number; percentage: number }[] {
    const metrics: { label: string; value: number; percentage: number }[] = [];
    if (data.topRulesTriggered && data.topRulesTriggered.length > 0) {
      const maxVal = Math.max(...data.topRulesTriggered.map(r => r.count), 10);
      for (const rule of data.topRulesTriggered) {
        metrics.push({
          label: rule.ruleId,
          value: rule.count,
          percentage: Math.min(100, Math.round((rule.count / maxVal) * 100))
        });
      }
    } else if (data.incidentsByCategory) {
      const entries = Object.entries(data.incidentsByCategory);
      const maxVal = Math.max(...entries.map(([, count]) => count), 1);
      for (const [cat, count] of entries) {
        metrics.push({
          label: cat.replace(/_/g, ' '),
          value: count,
          percentage: Math.min(100, Math.round((count / maxVal) * 100))
        });
      }
    }
    return metrics;
  }

  getHistoHeight(count: number): number {
    return Math.min(20, Math.max(3, count * 2));
  }

  getTimeLabels(data: SecurityOverview): string[] {
    if (!data.eventVolumeTrend || data.eventVolumeTrend.length === 0) {
      return ['T-24h', 'T-18h', 'T-12h', 'T-6h', 'Now'];
    }
    const step = Math.max(1, Math.floor(data.eventVolumeTrend.length / 5));
    const labels: string[] = [];
    for (let i = 0; i < data.eventVolumeTrend.length; i += step) {
      const b = data.eventVolumeTrend[i];
      try {
        const d = new Date(b.bucketTime);
        labels.push(`${d.getHours()}:00`);
      } catch {
        labels.push(b.bucketTime);
      }
    }
    return labels;
  }
}
