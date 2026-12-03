import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { SecurityApiService } from '../../core/services/security-api.service';
import { RateLimitDecision, RateLimitMetrics, RateLimitPolicy } from '../../core/models/security.models';

@Component({
  selector: 'app-rate-limit-guard',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="shadcn-page">
      <header class="shadcn-header">
        <div>
          <h1 class="shadcn-title">Atomic Rate Limiting &amp; L7 Burst Guard</h1>
          <p class="shadcn-subtitle">
            Distributed Redis Lua token-window quotas, edge 429 shedding, and automatic in-memory fallback telemetry.
          </p>
        </div>
        <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="loadMetrics()" [disabled]="loading()">
          {{ loading() ? 'Refreshing...' : 'Refresh Metrics' }}
        </button>
      </header>

      <div *ngIf="errorMessage()" class="shadcn-alert-destructive" role="alert">
        <span>{{ errorMessage() }}</span>
      </div>

      <!-- KPI Cards -->
      <section class="shadcn-grid-4" aria-label="Rate Limit Metrics">
        <div class="shadcn-card">
          <div class="shadcn-card-label">Requests Evaluated</div>
          <div class="shadcn-card-value">{{ metrics()?.totalEvaluated ?? 0 }}</div>
          <div class="shadcn-card-hint">Inline edge filter inspections</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">429 Requests Shed</div>
          <div class="shadcn-card-value shadcn-text-danger">{{ metrics()?.totalShed ?? 0 }}</div>
          <div class="shadcn-card-hint">Blocked before downstream routing</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Fallback Activations</div>
          <div class="shadcn-card-value">{{ metrics()?.fallbackActivations ?? 0 }}</div>
          <div class="shadcn-card-hint">Local thread-safe bucket mode</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Active Local Buckets</div>
          <div class="shadcn-card-value">{{ metrics()?.activeLocalBuckets ?? 0 }}</div>
          <div class="shadcn-card-hint">Tracked IP / subject keys</div>
        </div>
      </section>

      <!-- Policy Editor & Burst Probe -->
      <section class="shadcn-grid-2">
        <div class="shadcn-card">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">Tier Quota Policy</h2>
            <span class="shadcn-badge">SECURITY_ADMIN</span>
          </div>
          <p class="shadcn-card-desc">
            Configure atomic per-window request ceilings across gateway traffic tiers.
          </p>
          <div class="shadcn-form-grid">
            <div class="shadcn-form-group">
              <label class="shadcn-label" for="tierSelect">Traffic Tier</label>
              <select id="tierSelect" class="shadcn-input" [(ngModel)]="policyForm.tier">
                <option value="DEFAULT">DEFAULT</option>
                <option value="AUTH">AUTH</option>
                <option value="PUBLIC">PUBLIC</option>
                <option value="ADMIN">ADMIN</option>
              </select>
            </div>
            <div class="shadcn-form-group">
              <label class="shadcn-label" for="reqLimitInput">Requests / Window</label>
              <input id="reqLimitInput" type="number" min="1" class="shadcn-input" [(ngModel)]="policyForm.requestsPerWindow" />
            </div>
            <div class="shadcn-form-group">
              <label class="shadcn-label" for="windowSecInput">Window (Seconds)</label>
              <input id="windowSecInput" type="number" min="1" class="shadcn-input" [(ngModel)]="policyForm.windowSeconds" />
            </div>
            <div class="shadcn-form-group shadcn-checkbox-row">
              <label class="shadcn-label">
                <input type="checkbox" [(ngModel)]="policyForm.enabled" />
                Enforce quota inline
              </label>
            </div>
          </div>
          <button type="button" class="shadcn-btn shadcn-btn-primary" (click)="savePolicy()" [disabled]="savingPolicy()">
            {{ savingPolicy() ? 'Updating...' : 'Save Tier Policy' }}
          </button>
          <span *ngIf="policySavedMessage()" class="shadcn-saved-note">{{ policySavedMessage() }}</span>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">L7 Burst Quota Probe</h2>
            <span class="shadcn-badge">Live Evaluation</span>
          </div>
          <p class="shadcn-card-desc">
            Simulate an edge request for a client IP and path to inspect remaining quota and execution mode.
          </p>
          <div class="shadcn-form-group">
            <label class="shadcn-label" for="probeIpInput">Client IP</label>
            <input id="probeIpInput" type="text" class="shadcn-input" [(ngModel)]="probeIp" placeholder="198.51.100.10" />
          </div>
          <div class="shadcn-form-group">
            <label class="shadcn-label" for="probeRouteInput">Request Path</label>
            <input id="probeRouteInput" type="text" class="shadcn-input" [(ngModel)]="probePath" placeholder="/api/v1/auth/login" />
          </div>
          <button type="button" class="shadcn-btn shadcn-btn-primary" (click)="runProbe()" [disabled]="probing()">
            {{ probing() ? 'Evaluating...' : 'Simulate Request' }}
          </button>

          <div *ngIf="probeDecision()" class="shadcn-result-box" [class.blocked]="!probeDecision()?.allowed">
            <div class="shadcn-result-header">
              <span class="shadcn-badge" [class.shadcn-badge-danger]="!probeDecision()?.allowed" [class.shadcn-badge-success]="probeDecision()?.allowed">
                {{ probeDecision()?.allowed ? 'ALLOWED (200)' : 'SHED (429)' }}
              </span>
              <span class="shadcn-code-pill">{{ probeDecision()?.tier }} &middot; {{ probeDecision()?.mode }}</span>
            </div>
            <div class="shadcn-meta-line">
              Remaining: <code>{{ probeDecision()?.remaining }} / {{ probeDecision()?.limit }}</code>
              <span *ngIf="!probeDecision()?.allowed"> &middot; Retry-After: <code>{{ probeDecision()?.retryAfterSeconds }}s</code></span>
            </div>
          </div>
        </div>
      </section>

      <!-- Active Policies Table -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">Configured Tier Policies</h2>
          <span class="shadcn-badge">{{ metrics()?.policies?.length ?? 0 }} tiers</span>
        </div>
        <div class="shadcn-table-wrap">
          <table class="shadcn-table">
            <thead>
              <tr>
                <th>Tier</th>
                <th>Requests / Window</th>
                <th>Window (s)</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let p of metrics()?.policies">
                <td class="shadcn-mono">{{ p.tier }}</td>
                <td>{{ p.requestsPerWindow }}</td>
                <td>{{ p.windowSeconds }}s</td>
                <td>
                  <span class="shadcn-badge" [class.shadcn-badge-success]="p.enabled">
                    {{ p.enabled ? 'ENABLED' : 'BYPASSED' }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Recent 429 Shed Events -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">Recent 429 Shed Events</h2>
          <span class="shadcn-badge">{{ metrics()?.recentShedEvents?.length ?? 0 }} events</span>
        </div>
        <div class="shadcn-table-wrap">
          <table class="shadcn-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Tier</th>
                <th>Path</th>
                <th>Bucket Key</th>
                <th>Mode</th>
                <th>Retry-After</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let evt of metrics()?.recentShedEvents">
                <td class="shadcn-mono">{{ evt.timestamp }}</td>
                <td><span class="shadcn-badge shadcn-badge-danger">{{ evt.tier }}</span></td>
                <td class="shadcn-mono">{{ evt.path }}</td>
                <td class="shadcn-mono">{{ evt.bucketKey }}</td>
                <td class="shadcn-mono">{{ evt.mode }}</td>
                <td>{{ evt.retryAfterSeconds }}s</td>
              </tr>
              <tr *ngIf="!metrics()?.recentShedEvents?.length">
                <td colspan="6" class="shadcn-empty">No 429 rate-limit shed events recorded yet.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `,
  styles: [`
    .shadcn-page {
      background: #F8F9FA;
      min-height: 100%;
      padding: 24px;
      color: #0F172A;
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
    .shadcn-title {
      margin: 0;
      font-size: 1.5rem;
      font-weight: 500;
      letter-spacing: -0.02em;
      color: #0F172A;
    }
    .shadcn-subtitle {
      margin: 4px 0 0;
      font-size: 0.875rem;
      color: #64748B;
      font-weight: 400;
    }
    .shadcn-grid-4 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
    }
    .shadcn-grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 16px;
    }
    .shadcn-card {
      background: #FFFFFF;
      border: 1px solid #E2E8F0;
      border-radius: 8px;
      padding: 18px 20px;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }
    .shadcn-card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .shadcn-card-title {
      margin: 0;
      font-size: 1rem;
      font-weight: 500;
      color: #0F172A;
    }
    .shadcn-card-desc {
      margin: 0 0 14px;
      font-size: 0.8125rem;
      color: #64748B;
      line-height: 1.45;
    }
    .shadcn-card-label {
      font-size: 0.8125rem;
      color: #64748B;
      font-weight: 500;
    }
    .shadcn-card-value {
      margin-top: 6px;
      font-size: 1.625rem;
      font-weight: 500;
      color: #0F172A;
      font-variant-numeric: tabular-nums;
    }
    .shadcn-card-hint {
      margin-top: 4px;
      font-size: 0.75rem;
      color: #94A3B8;
    }
    .shadcn-text-danger {
      color: #DC2626;
    }
    .shadcn-form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 12px;
      margin-bottom: 12px;
    }
    .shadcn-form-group {
      margin-bottom: 12px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .shadcn-checkbox-row {
      justify-content: flex-end;
    }
    .shadcn-label {
      font-size: 0.8125rem;
      font-weight: 500;
      color: #334155;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .shadcn-input {
      width: 100%;
      box-sizing: border-box;
      border: 1px solid #E2E8F0;
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 0.875rem;
      color: #0F172A;
      background: #FFFFFF;
      font-family: inherit;
    }
    .shadcn-btn {
      border-radius: 6px;
      padding: 8px 14px;
      font-size: 0.875rem;
      font-weight: 500;
      cursor: pointer;
      border: 1px solid transparent;
      white-space: nowrap;
    }
    .shadcn-btn-primary {
      background: #0F172A;
      color: #FFFFFF;
    }
    .shadcn-btn-outline {
      background: #FFFFFF;
      border-color: #E2E8F0;
      color: #0F172A;
    }
    .shadcn-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .shadcn-saved-note {
      margin-left: 10px;
      font-size: 0.8125rem;
      color: #15803D;
    }
    .shadcn-badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 9999px;
      font-size: 0.75rem;
      font-weight: 500;
      background: #F1F5F9;
      color: #334155;
      border: 1px solid #E2E8F0;
    }
    .shadcn-badge-danger {
      background: #FEF2F2;
      color: #B91C1C;
      border-color: #FECACA;
    }
    .shadcn-badge-success {
      background: #F0FDF4;
      color: #15803D;
      border-color: #BBF7D0;
    }
    .shadcn-result-box {
      margin-top: 14px;
      padding: 12px;
      border-radius: 6px;
      border: 1px solid #E2E8F0;
      background: #F8FAFC;
    }
    .shadcn-result-box.blocked {
      border-color: #FECACA;
      background: #FEF2F2;
    }
    .shadcn-result-header {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 6px;
    }
    .shadcn-code-pill {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.75rem;
      color: #475569;
    }
    .shadcn-meta-line {
      font-size: 0.8125rem;
      color: #334155;
    }
    .shadcn-alert-destructive {
      padding: 10px 14px;
      border-radius: 6px;
      border: 1px solid #FECACA;
      background: #FEF2F2;
      color: #B91C1C;
      font-size: 0.875rem;
    }
    .shadcn-table-wrap {
      overflow-x: auto;
    }
    .shadcn-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.8125rem;
    }
    .shadcn-table th, .shadcn-table td {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid #E2E8F0;
      font-weight: 400;
    }
    .shadcn-table th {
      color: #64748B;
      font-weight: 500;
    }
    .shadcn-mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.75rem;
    }
    .shadcn-empty {
      text-align: center;
      color: #64748B;
      padding: 20px;
    }
  `]
})
export class RateLimitGuardComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  readonly metrics = signal<RateLimitMetrics | null>(null);
  readonly loading = signal<boolean>(false);
  readonly errorMessage = signal<string | null>(null);

  policyForm: RateLimitPolicy = {
    tier: 'AUTH',
    requestsPerWindow: 20,
    windowSeconds: 60,
    enabled: true
  };
  readonly savingPolicy = signal<boolean>(false);
  readonly policySavedMessage = signal<string | null>(null);

  probeIp = '198.51.100.10';
  probePath = '/api/v1/auth/login';
  readonly probing = signal<boolean>(false);
  readonly probeDecision = signal<RateLimitDecision | null>(null);

  ngOnInit(): void {
    this.loadMetrics();
  }

  loadMetrics(): void {
    this.loading.set(true);
    this.errorMessage.set(null);
    this.api.getRateLimitMetrics().subscribe({
      next: (data) => {
        this.metrics.set(data);
        this.loading.set(false);
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to load rate-limit metrics.');
        this.loading.set(false);
      }
    });
  }

  savePolicy(): void {
    this.savingPolicy.set(true);
    this.policySavedMessage.set(null);
    this.api.upsertRateLimitPolicy({ ...this.policyForm }).subscribe({
      next: (saved) => {
        this.savingPolicy.set(false);
        this.policySavedMessage.set(`Updated ${saved.tier} (${saved.requestsPerWindow}/${saved.windowSeconds}s)`);
        this.loadMetrics();
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to update rate-limit policy.');
        this.savingPolicy.set(false);
      }
    });
  }

  runProbe(): void {
    this.probing.set(true);
    this.api.probeRateLimit(this.probeIp.trim() || '198.51.100.10', this.probePath.trim() || '/api/v1/customers').subscribe({
      next: (decision) => {
        this.probeDecision.set(decision);
        this.probing.set(false);
        this.loadMetrics();
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Rate-limit probe failed.');
        this.probing.set(false);
      }
    });
  }
}
