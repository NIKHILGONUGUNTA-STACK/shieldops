import { Component, OnInit, OnDestroy, inject, signal, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, ActivatedRoute, RouterLink } from '@angular/router';
import { SecurityApiService } from '../../../core/services/security-api.service';
import {
  IncidentResponse,
  IncidentPageResponse,
  IncidentSeverity,
  IncidentStatus,
  IncidentFilterParams,
  ProblemDetail
} from '../../../core/models/security.models';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';
import { StatusBadgeComponent } from '../../../shared/components/status-badge/status-badge.component';
import { LoadingSpinnerComponent } from '../../../shared/components/loading-spinner/loading-spinner.component';
import { EmptyStateComponent } from '../../../shared/components/empty-state/empty-state.component';

@Component({
  selector: 'app-incidents-list',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    RouterLink,
    SeverityBadgeComponent,
    StatusBadgeComponent,
    LoadingSpinnerComponent,
    EmptyStateComponent
  ],
  template: `
    <div class="shadcn-page">
      <!-- Header -->
      <header class="shadcn-header">
        <div>
          <h1 class="shadcn-title">Correlated Incident Queue</h1>
          <p class="shadcn-subtitle">
            Server-side correlated intrusion campaigns requiring analyst triage, SOAR containment, and lifecycle audit.
          </p>
        </div>
        <div class="shadcn-header-actions">
          <span *ngIf="lastSyncedAt() as synced" class="shadcn-mono shadcn-muted shadcn-synced-label">
            Synced {{ formatTimeOnly(synced) }}
          </span>
          <button
            type="button"
            (click)="toggleAutoRefresh()"
            class="shadcn-btn shadcn-btn-outline"
            [class.shadcn-btn-active]="autoRefresh()"
          >
            {{ autoRefresh() ? 'Auto-refresh: ON (30s)' : 'Auto-refresh: OFF' }}
          </button>
          <button
            type="button"
            (click)="exportCsv()"
            class="shadcn-btn shadcn-btn-outline"
            [disabled]="filteredIncidents().length === 0"
          >
            Export CSV
          </button>
          <button type="button" (click)="refresh()" class="shadcn-btn shadcn-btn-outline" [disabled]="loading()">
            {{ loading() ? 'Refreshing...' : 'Refresh Queue' }}
          </button>
        </div>
      </header>

      <!-- KPI Triage Strip -->
      <section class="shadcn-grid-4" aria-label="Incident Queue Metrics">
        <div class="shadcn-card">
          <div class="shadcn-card-label">Total Incidents</div>
          <div class="shadcn-card-value">{{ pageData()?.totalElements ?? 0 }}</div>
          <div class="shadcn-card-hint">Matching current server filters</div>
        </div>
        <div class="shadcn-card">
          <div class="shadcn-card-label">Critical Severity</div>
          <div class="shadcn-card-value shadcn-text-danger">{{ criticalCount() }}</div>
          <div class="shadcn-card-hint">On page {{ currentPage() + 1 }}</div>
        </div>
        <div class="shadcn-card">
          <div class="shadcn-card-label">Open / Investigating</div>
          <div class="shadcn-card-value">{{ activeTriageCount() }}</div>
          <div class="shadcn-card-hint">On page {{ currentPage() + 1 }}</div>
        </div>
        <div class="shadcn-card">
          <div class="shadcn-card-label">Contained / Resolved</div>
          <div class="shadcn-card-value shadcn-text-success">{{ mitigatedCount() }}</div>
          <div class="shadcn-card-hint">On page {{ currentPage() + 1 }}</div>
        </div>
      </section>

      <!-- Quick Triage Pills -->
      <div class="shadcn-triage-pills" role="group" aria-label="Quick triage filters">
        <button
          type="button"
          class="shadcn-pill"
          [class.shadcn-pill-active]="!selectedStatus() && !selectedSeverity()"
          (click)="applyQuickTriage('ALL')"
        >
          All Queue
        </button>
        <button
          type="button"
          class="shadcn-pill"
          [class.shadcn-pill-active]="selectedStatus() === 'OPEN' && !selectedSeverity()"
          (click)="applyQuickTriage('OPEN')"
        >
          Open
        </button>
        <button
          type="button"
          class="shadcn-pill"
          [class.shadcn-pill-active]="selectedStatus() === 'INVESTIGATING' && !selectedSeverity()"
          (click)="applyQuickTriage('INVESTIGATING')"
        >
          Investigating
        </button>
        <button
          type="button"
          class="shadcn-pill"
          [class.shadcn-pill-active]="selectedSeverity() === 'CRITICAL'"
          (click)="applyQuickTriage('CRITICAL')"
        >
          Critical Only
        </button>
      </div>

      <!-- Filter & Search Card -->
      <section class="shadcn-card">
        <div class="shadcn-filter-grid">
          <div class="shadcn-form-group shadcn-search-col">
            <label for="incidentSearchInput" class="shadcn-label">Search Current Page</label>
            <input
              id="incidentSearchInput"
              type="text"
              class="shadcn-input"
              [ngModel]="searchQuery()"
              (ngModelChange)="searchQuery.set($event)"
              placeholder="Filter by target IP/customer, rule ID, or summary..."
            />
          </div>

          <div class="shadcn-form-group">
            <label for="statusFilter" class="shadcn-label">Status</label>
            <select id="statusFilter" [value]="selectedStatus()" (change)="onStatusChange($event)" class="shadcn-input">
              <option value="">All Statuses</option>
              <option value="OPEN">Open</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="CONTAINED">Contained</option>
              <option value="RESOLVED">Resolved</option>
              <option value="FALSE_POSITIVE">False Positive</option>
            </select>
          </div>

          <div class="shadcn-form-group">
            <label for="severityFilter" class="shadcn-label">Severity</label>
            <select id="severityFilter" [value]="selectedSeverity()" (change)="onSeverityChange($event)" class="shadcn-input">
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFO">Info</option>
            </select>
          </div>

          <div class="shadcn-form-group">
            <label for="categoryFilter" class="shadcn-label">Threat Category</label>
            <select id="categoryFilter" [value]="selectedCategory()" (change)="onCategoryChange($event)" class="shadcn-input">
              <option value="">All Categories</option>
              <option value="COMPLEX_INTRUSION">Complex Intrusion</option>
              <option value="CREDENTIAL_ACCESS">Credential Access</option>
              <option value="API_SECURITY_VIOLATION">API Security Violation</option>
              <option value="BOLA">BOLA (Broken Object Level Auth)</option>
              <option value="AUTH_ANOMALY">Authentication Anomaly</option>
              <option value="DATA_EXFILTRATION">Excessive Data Access</option>
              <option value="RATE_BURST">Request Rate Burst</option>
              <option value="RECON_PROBE">Reconnaissance Probe</option>
              <option value="INJECTION_ATTEMPT">Injection Indicator</option>
              <option value="MULTI_VECTOR_CAMPAIGN">Multi-Vector Campaign</option>
            </select>
          </div>

          <div class="shadcn-form-group">
            <label for="sortBySelect" class="shadcn-label">Sort By</label>
            <select id="sortBySelect" [value]="selectedSortBy()" (change)="onSortByChange($event)" class="shadcn-input">
              <option value="lastEventAt">Last Event Detected</option>
              <option value="createdAt">First Created</option>
              <option value="severity">Severity</option>
              <option value="eventCount">Event Volume</option>
            </select>
          </div>

          <div class="shadcn-form-group">
            <label for="sortDirSelect" class="shadcn-label">Direction</label>
            <select id="sortDirSelect" [value]="selectedSortDirection()" (change)="onSortDirectionChange($event)" class="shadcn-input">
              <option value="DESC">Descending</option>
              <option value="ASC">Ascending</option>
            </select>
          </div>

          <div class="shadcn-form-group shadcn-reset-col">
            <button type="button" (click)="resetFilters()" class="shadcn-btn shadcn-btn-outline" [disabled]="!hasActiveFilters()">
              Reset Filters
            </button>
          </div>
        </div>
      </section>

      <!-- Loading -->
      <app-loading-spinner *ngIf="loading()" message="Loading correlated incidents..."></app-loading-spinner>

      <!-- Error -->
      <div *ngIf="error()" class="error-panel shadcn-alert-destructive" role="alert">
        <div>{{ error()?.detail || 'Failed to load Incident Queue.' }}</div>
        <button type="button" (click)="refresh()" class="shadcn-btn shadcn-btn-outline" style="margin-top: 8px;">Retry</button>
      </div>

      <!-- Queue Table Card -->
      <section *ngIf="!loading() && pageData() as data" class="shadcn-card">
        <div class="shadcn-meta-bar">
          <span class="shadcn-mono shadcn-muted">
            Showing {{ filteredIncidents().length }} of {{ data.totalElements || 0 }} incidents (Page {{ (data.page || 0) + 1 }} of {{ data.totalPages || 1 }})
          </span>
          <div class="shadcn-page-size">
            <label for="pageSizeSelect" class="shadcn-muted" style="font-size: 0.75rem;">Rows per page</label>
            <select id="pageSizeSelect" [value]="selectedPageSize()" (change)="onPageSizeChange($event)" class="shadcn-input shadcn-select-compact">
              <option [value]="10">10</option>
              <option [value]="20">20</option>
              <option [value]="50">50</option>
              <option [value]="100">100</option>
            </select>
          </div>
        </div>

        <app-empty-state
          *ngIf="filteredIncidents().length === 0"
          title="No Incidents Match Filters"
          message="No security incidents match the selected status, severity, category, or search filters."
        ></app-empty-state>

        <div *ngIf="filteredIncidents().length > 0" class="shadcn-table-wrap">
          <table class="shadcn-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Status</th>
                <th>Rule ID</th>
                <th>Category</th>
                <th>Target Entity</th>
                <th>Events</th>
                <th>First Detected</th>
                <th>Last Active</th>
                <th>Summary</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let inc of filteredIncidents()">
                <td><app-severity-badge [severity]="inc.severity"></app-severity-badge></td>
                <td><app-status-badge [status]="inc.status"></app-status-badge></td>
                <td class="shadcn-mono">{{ inc.ruleId }}</td>
                <td><span class="shadcn-badge">{{ inc.threatCategory }}</span></td>
                <td class="shadcn-mono" [title]="inc.targetEntityValue">{{ truncate(inc.targetEntityValue, 24) }}</td>
                <td class="shadcn-mono">{{ inc.eventCount }}</td>
                <td class="shadcn-mono shadcn-muted">{{ formatDateTime(inc.firstDetectedAt) }}</td>
                <td class="shadcn-mono shadcn-muted">{{ formatDateTime(inc.lastEventAt) }}</td>
                <td class="shadcn-summary-cell" [title]="inc.summary">{{ inc.summary }}</td>
                <td>
                  <a [routerLink]="['/incidents', inc.id]" class="shadcn-btn shadcn-btn-primary shadcn-link-btn">
                    Investigate →
                  </a>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div *ngIf="data.totalPages > 1" class="shadcn-pagination">
          <button type="button" (click)="goToPage(data.page - 1)" [disabled]="data.first" class="shadcn-btn shadcn-btn-outline">
            ← Previous
          </button>
          <span class="shadcn-mono shadcn-muted">Page {{ data.page + 1 }} / {{ data.totalPages }}</span>
          <button type="button" (click)="goToPage(data.page + 1)" [disabled]="data.last" class="shadcn-btn shadcn-btn-outline">
            Next →
          </button>
        </div>
      </section>
    </div>
  `,
  styles: [`
    .shadcn-page {
      background: var(--bg-canvas);
      min-height: 100%;
      padding: 24px;
      color: var(--text-primary);
      font-weight: 400;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }
    .shadcn-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
    }
    .shadcn-header-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .shadcn-synced-label {
      font-size: 0.75rem;
      padding-right: 4px;
    }
    .shadcn-triage-pills {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .shadcn-pill {
      border: 1px solid var(--border-card);
      background: var(--bg-card);
      color: var(--text-secondary);
      border-radius: 9999px;
      padding: 6px 14px;
      font-size: 0.8125rem;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease;
    }
    .shadcn-pill:hover {
      background: var(--bg-hover);
      color: var(--text-primary);
    }
    .shadcn-pill-active {
      background: var(--text-primary);
      color: var(--text-inverse);
      border-color: var(--text-primary);
    }
    .shadcn-btn-active {
      border-color: var(--text-primary);
      background: var(--bg-muted);
    }
    .shadcn-title {
      margin: 0;
      font-size: 1.5rem;
      font-weight: 500;
      letter-spacing: -0.02em;
      color: var(--text-primary);
    }
    .shadcn-subtitle {
      margin: 4px 0 0;
      font-size: 0.875rem;
      color: var(--text-secondary);
      font-weight: 400;
    }
    .shadcn-grid-4 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
    }
    .shadcn-card {
      background: var(--bg-card);
      border: 1px solid var(--border-card);
      border-radius: 8px;
      padding: 18px 20px;
    }
    .shadcn-card-label {
      font-size: 0.8125rem;
      color: var(--text-secondary);
      font-weight: 500;
    }
    .shadcn-card-value {
      margin-top: 6px;
      font-size: 1.625rem;
      font-weight: 500;
      color: var(--text-primary);
      font-variant-numeric: tabular-nums;
    }
    .shadcn-card-hint {
      margin-top: 4px;
      font-size: 0.75rem;
      color: var(--text-muted);
    }
    .shadcn-text-danger { color: var(--accent-red); }
    .shadcn-text-success { color: var(--accent-green); }
    .shadcn-filter-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 12px;
      align-items: end;
    }
    .shadcn-search-col {
      grid-column: span 2;
    }
    .shadcn-form-group {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .shadcn-reset-col {
      justify-content: flex-end;
    }
    .shadcn-label {
      font-size: 0.8125rem;
      font-weight: 500;
      color: var(--text-secondary);
    }
    .shadcn-input {
      width: 100%;
      box-sizing: border-box;
      border: 1px solid var(--border-input);
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 0.875rem;
      color: var(--text-primary);
      background: var(--bg-input);
      font-family: inherit;
    }
    .shadcn-select-compact {
      width: auto;
      padding: 5px 28px 5px 10px;
      font-size: 0.8125rem;
    }
    .shadcn-btn {
      border-radius: 6px;
      padding: 8px 14px;
      font-size: 0.875rem;
      font-weight: 500;
      cursor: pointer;
      border: 1px solid transparent;
      white-space: nowrap;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .shadcn-link-btn {
      padding: 6px 10px;
      font-size: 0.8125rem;
    }
    .shadcn-btn-primary {
      background: var(--text-primary);
      color: var(--text-inverse);
    }
    .shadcn-btn-outline {
      background: var(--bg-card);
      border-color: var(--border-default);
      color: var(--text-primary);
    }
    .shadcn-btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    .shadcn-meta-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      margin-bottom: 14px;
    }
    .shadcn-page-size {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .shadcn-badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 9999px;
      font-size: 0.75rem;
      font-weight: 500;
      background: var(--bg-muted);
      color: var(--text-secondary);
      border: 1px solid var(--border-default);
    }
    .shadcn-alert-destructive {
      padding: 12px 14px;
      border-radius: 6px;
      border: 1px solid var(--accent-red-border);
      background: var(--accent-red-subtle);
      color: var(--accent-red);
      font-size: 0.875rem;
    }
    .shadcn-table-wrap { overflow-x: auto; }
    .shadcn-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.8125rem;
    }
    .shadcn-table th, .shadcn-table td {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border-subtle);
      font-weight: 400;
      color: var(--text-primary);
      vertical-align: middle;
    }
    .shadcn-table th {
      color: var(--text-secondary);
      font-weight: 500;
    }
    .shadcn-summary-cell {
      max-width: 280px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .shadcn-mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.75rem;
    }
    .shadcn-muted {
      color: var(--text-muted);
    }
    .shadcn-pagination {
      display: flex;
      justify-content: flex-end;
      align-items: center;
      gap: 12px;
      margin-top: 14px;
    }
    @media (max-width: 768px) {
      .shadcn-search-col { grid-column: span 1; }
    }
  `]
})
export class IncidentsListComponent implements OnInit, OnDestroy {
  private readonly api = inject(SecurityApiService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);

  readonly autoRefresh = signal<boolean>(false);
  readonly lastSyncedAt = signal<Date | null>(null);
  private refreshTimerId: ReturnType<typeof setInterval> | null = null;

  readonly loading = signal<boolean>(true);
  readonly error = signal<ProblemDetail | null>(null);
  readonly pageData = signal<IncidentPageResponse | null>(null);

  readonly currentPage = signal<number>(0);
  readonly selectedPageSize = signal<number>(20);
  readonly selectedStatus = signal<IncidentStatus | ''>('');
  readonly selectedSeverity = signal<IncidentSeverity | ''>('');
  readonly selectedCategory = signal<string>('');
  readonly selectedSortBy = signal<string>('lastEventAt');
  readonly selectedSortDirection = signal<'DESC' | 'ASC'>('DESC');
  readonly searchQuery = signal<string>('');

  readonly filteredIncidents = computed<IncidentResponse[]>(() => {
    const list = this.pageData()?.incidents || this.pageData()?.content || [];
    const q = this.searchQuery().trim().toLowerCase();
    if (!q) return list;
    return list.filter(inc =>
      (inc.targetEntityValue || '').toLowerCase().includes(q) ||
      (inc.ruleId || '').toLowerCase().includes(q) ||
      (inc.summary || '').toLowerCase().includes(q) ||
      (inc.threatCategory || '').toLowerCase().includes(q) ||
      (inc.id || '').toLowerCase().includes(q)
    );
  });

  readonly criticalCount = computed(() =>
    this.filteredIncidents().filter(i => i.severity === 'CRITICAL').length
  );

  readonly activeTriageCount = computed(() =>
    this.filteredIncidents().filter(i => i.status === 'OPEN' || i.status === 'INVESTIGATING').length
  );

  readonly mitigatedCount = computed(() =>
    this.filteredIncidents().filter(i => i.status === 'CONTAINED' || i.status === 'RESOLVED').length
  );

  ngOnInit(): void {
    this.route.queryParams.subscribe(params => {
      if (params['page'] !== undefined) this.currentPage.set(parseInt(params['page'], 10) || 0);
      if (params['size'] !== undefined) this.selectedPageSize.set(parseInt(params['size'], 10) || 20);
      if (params['status'] !== undefined) this.selectedStatus.set(params['status'] as IncidentStatus);
      if (params['severity'] !== undefined) this.selectedSeverity.set(params['severity'] as IncidentSeverity);
      if (params['threatCategory'] !== undefined) this.selectedCategory.set(params['threatCategory']);
      if (params['sortBy'] !== undefined) this.selectedSortBy.set(params['sortBy']);
      if (params['sortDirection'] !== undefined) {
        this.selectedSortDirection.set(params['sortDirection'].toUpperCase() === 'ASC' ? 'ASC' : 'DESC');
      }

      this.loadIncidents();
    });
  }

  loadIncidents(): void {
    this.loading.set(true);
    this.error.set(null);

    const filterParams: IncidentFilterParams = {
      page: this.currentPage(),
      size: this.selectedPageSize(),
      sortBy: this.selectedSortBy(),
      sortDirection: this.selectedSortDirection().toLowerCase() as 'asc' | 'desc'
    };

    if (this.selectedStatus()) filterParams.status = this.selectedStatus() as IncidentStatus;
    if (this.selectedSeverity()) filterParams.severity = this.selectedSeverity() as IncidentSeverity;
    if (this.selectedCategory()) filterParams.threatCategory = this.selectedCategory();

    this.api.getIncidents(filterParams).subscribe({
      next: (res) => {
        const list = res?.incidents || res?.content || [];
        this.pageData.set({
          ...res,
          incidents: list,
          content: list
        });
        this.lastSyncedAt.set(new Date());
        this.loading.set(false);
      },
      error: (err: ProblemDetail) => {
        this.error.set(err);
        this.loading.set(false);
      }
    });
  }

  updateUrlParams(): void {
    const queryParams: Record<string, string | number | null> = {
      page: this.currentPage() > 0 ? this.currentPage() : null,
      size: this.selectedPageSize() !== 20 ? this.selectedPageSize() : null,
      status: this.selectedStatus() || null,
      severity: this.selectedSeverity() || null,
      threatCategory: this.selectedCategory() || null,
      sortBy: this.selectedSortBy() !== 'lastEventAt' ? this.selectedSortBy() : null,
      sortDirection: this.selectedSortDirection() !== 'DESC' ? this.selectedSortDirection() : null
    };

    this.router.navigate([], {
      relativeTo: this.route,
      queryParams,
      queryParamsHandling: 'merge'
    });
  }

  onStatusChange(event: Event): void {
    const value = (event.target as HTMLSelectElement).value as IncidentStatus | '';
    this.selectedStatus.set(value);
    this.currentPage.set(0);
    this.updateUrlParams();
  }

  onSeverityChange(event: Event): void {
    const value = (event.target as HTMLSelectElement).value as IncidentSeverity | '';
    this.selectedSeverity.set(value);
    this.currentPage.set(0);
    this.updateUrlParams();
  }

  onCategoryChange(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    this.selectedCategory.set(value);
    this.currentPage.set(0);
    this.updateUrlParams();
  }

  onSortByChange(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    this.selectedSortBy.set(value);
    this.currentPage.set(0);
    this.updateUrlParams();
  }

  onSortDirectionChange(event: Event): void {
    const value = (event.target as HTMLSelectElement).value as 'DESC' | 'ASC';
    this.selectedSortDirection.set(value);
    this.currentPage.set(0);
    this.updateUrlParams();
  }

  onPageSizeChange(event: Event): void {
    const value = parseInt((event.target as HTMLSelectElement).value, 10);
    this.selectedPageSize.set(value);
    this.currentPage.set(0);
    this.updateUrlParams();
  }

  goToPage(page: number): void {
    if (page >= 0) {
      this.currentPage.set(page);
      this.updateUrlParams();
    }
  }

  resetFilters(): void {
    this.searchQuery.set('');
    this.selectedStatus.set('');
    this.selectedSeverity.set('');
    this.selectedCategory.set('');
    this.selectedSortBy.set('lastEventAt');
    this.selectedSortDirection.set('DESC');
    this.currentPage.set(0);
    this.updateUrlParams();
  }

  hasActiveFilters(): boolean {
    return !!(
      this.searchQuery().trim() ||
      this.selectedStatus() ||
      this.selectedSeverity() ||
      this.selectedCategory() ||
      this.selectedSortBy() !== 'lastEventAt' ||
      this.selectedSortDirection() !== 'DESC'
    );
  }

  applyQuickTriage(preset: 'ALL' | 'OPEN' | 'INVESTIGATING' | 'CRITICAL'): void {
    this.currentPage.set(0);
    if (preset === 'ALL') {
      this.selectedStatus.set('');
      this.selectedSeverity.set('');
    } else if (preset === 'OPEN' || preset === 'INVESTIGATING') {
      this.selectedStatus.set(preset);
      this.selectedSeverity.set('');
    } else if (preset === 'CRITICAL') {
      this.selectedStatus.set('');
      this.selectedSeverity.set('CRITICAL');
    }
    this.updateUrlParams();
  }

  exportCsv(): void {
    const rows = this.filteredIncidents();
    if (rows.length === 0) return;

    const escapeCsv = (val: unknown): string => {
      const str = String(val ?? '');
      return `"${str.replace(/"/g, '""')}"`;
    };

    const headers = ['ID', 'Severity', 'Status', 'Rule ID', 'Category', 'Target Type', 'Target Value', 'Event Count', 'First Detected', 'Last Active', 'Summary'];
    const lines = [
      headers.join(','),
      ...rows.map(r => [
        escapeCsv(r.id),
        escapeCsv(r.severity),
        escapeCsv(r.status),
        escapeCsv(r.ruleId),
        escapeCsv(r.threatCategory),
        escapeCsv(r.targetEntityType),
        escapeCsv(r.targetEntityValue),
        escapeCsv(r.eventCount),
        escapeCsv(r.firstDetectedAt),
        escapeCsv(r.lastEventAt),
        escapeCsv(r.summary)
      ].join(','))
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegis-incidents-page-${this.currentPage() + 1}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  }

  formatTimeOnly(date: Date): string {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  refresh(): void {
    this.loadIncidents();
  }

  toggleAutoRefresh(): void {
    const next = !this.autoRefresh();
    this.autoRefresh.set(next);
    if (this.refreshTimerId !== null) {
      clearInterval(this.refreshTimerId);
      this.refreshTimerId = null;
    }
    if (next) {
      this.refreshTimerId = setInterval(() => {
        if (!this.loading()) {
          this.loadIncidents();
        }
      }, 30000);
    }
  }

  ngOnDestroy(): void {
    if (this.refreshTimerId !== null) {
      clearInterval(this.refreshTimerId);
      this.refreshTimerId = null;
    }
  }

  formatDateTime(isoString: string): string {
    if (!isoString) return '—';
    try {
      const date = new Date(isoString);
      return date.toLocaleDateString() + ' ' + date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    } catch {
      return isoString;
    }
  }

  truncate(str: string, len: number): string {
    if (!str) return '—';
    return str.length > len ? str.substring(0, len) + '…' : str;
  }
}
