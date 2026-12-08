import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { SecurityApiService } from '../../core/services/security-api.service';
import { PolicyControlStatus, PolicyRollbackResult } from '../../core/models/security.models';

@Component({
  selector: 'app-policy-killswitch',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="shadcn-page">
      <header class="shadcn-header">
        <div>
          <h1 class="shadcn-title">HA Policy Persistence &amp; Canary Kill-Switch</h1>
          <p class="shadcn-subtitle">
            PostgreSQL-backed runtime policy hydration, instant SHADOW_AUDIT_ONLY fail-open switch, and one-click rule rollback.
          </p>
        </div>
        <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="loadStatus()" [disabled]="loading()">
          {{ loading() ? 'Refreshing...' : 'Refresh Control State' }}
        </button>
      </header>

      <div *ngIf="errorMessage()" class="shadcn-alert-destructive" role="alert">
        <span>{{ errorMessage() }}</span>
      </div>

      <!-- KPI Cards -->
      <section class="shadcn-grid-4" aria-label="Policy Control Metrics">
        <div class="shadcn-card">
          <div class="shadcn-card-label">Enforcement Mode</div>
          <div class="shadcn-card-value">
            <span
              class="shadcn-badge"
              [class.shadcn-badge-success]="status()?.enforcementMode === 'ENFORCING'"
              [class.shadcn-badge-danger]="status()?.enforcementMode === 'SHADOW_AUDIT_ONLY'"
            >
              {{ status()?.enforcementMode || 'ENFORCING' }}
            </span>
          </div>
          <div class="shadcn-card-hint">Updated by {{ status()?.updatedBy || 'system' }}</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Active Workflow Rules</div>
          <div class="shadcn-card-value">{{ status()?.activeWorkflowRuleCount ?? 0 }}</div>
          <div class="shadcn-card-hint">Hydrated across cluster nodes</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Active WAF Bans</div>
          <div class="shadcn-card-value">{{ status()?.activeWafBanCount ?? 0 }}</div>
          <div class="shadcn-card-hint">{{ status()?.persistedWafBans?.length ?? 0 }} persisted records</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Canary Rollbacks</div>
          <div class="shadcn-card-value">{{ status()?.rollbackCount ?? 0 }}</div>
          <div class="shadcn-card-hint">Instant rule reversions</div>
        </div>
      </section>

      <!-- Emergency Kill-Switch Console -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">Emergency Global Kill-Switch</h2>
          <span class="shadcn-badge">Zero-Restart Failover</span>
        </div>
        <p class="shadcn-card-desc">
          Switch all dynamic workflow guards and WAF enforcement to <code>SHADOW_AUDIT_ONLY</code> (preserving telemetry while failing open for business SLAs) or restore strict <code>ENFORCING</code> mode.
        </p>
        <div class="shadcn-form-group">
          <label class="shadcn-label" for="killSwitchReasonInput">Change Reason</label>
          <input
            id="killSwitchReasonInput"
            type="text"
            class="shadcn-input"
            [(ngModel)]="killSwitchReason"
            placeholder="Canary latency spike or false-positive mitigation"
          />
        </div>
        <div class="shadcn-btn-row">
          <button
            type="button"
            class="shadcn-btn shadcn-btn-destructive"
            (click)="setKillSwitch(true)"
            [disabled]="toggling() || status()?.shadowAuditOnly"
          >
            Activate SHADOW_AUDIT_ONLY
          </button>
          <button
            type="button"
            class="shadcn-btn shadcn-btn-primary"
            (click)="setKillSwitch(false)"
            [disabled]="toggling() || !status()?.shadowAuditOnly"
          >
            Restore ENFORCING Mode
          </button>
        </div>
      </section>

      <!-- One-Click Per-Rule Rollback & Persisted Policies Table -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">Persisted Runtime Policies &amp; Canary Rollback</h2>
          <span class="shadcn-badge">{{ status()?.persistedPolicies?.length ?? 0 }} policies</span>
        </div>

        <div *ngIf="lastRollback()" class="shadcn-saved-note" style="margin-bottom: 12px;">
          Rolled back <code>{{ lastRollback()?.ruleId }}</code> ({{ lastRollback()?.status }})
        </div>

        <div class="shadcn-table-wrap">
          <table class="shadcn-table">
            <thead>
              <tr>
                <th>Policy ID</th>
                <th>Type</th>
                <th>Target Pattern</th>
                <th>Status</th>
                <th>Updated At</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let pol of status()?.persistedPolicies">
                <td class="shadcn-mono">{{ pol.policyId }}</td>
                <td>{{ pol.policyType }}</td>
                <td class="shadcn-mono">{{ pol.targetPattern }}</td>
                <td>
                  <span
                    class="shadcn-badge"
                    [class.shadcn-badge-success]="pol.status === 'ACTIVE'"
                    [class.shadcn-badge-danger]="pol.status === 'ROLLED_BACK'"
                  >
                    {{ pol.status }}
                  </span>
                </td>
                <td class="shadcn-mono">{{ pol.updatedAtIso }}</td>
                <td>
                  <button
                    type="button"
                    class="shadcn-btn shadcn-btn-outline"
                    (click)="rollbackRule(pol.policyId)"
                    [disabled]="pol.status === 'ROLLED_BACK' || rollingBack()"
                  >
                    Rollback
                  </button>
                </td>
              </tr>
              <tr *ngIf="!status()?.persistedPolicies?.length">
                <td colspan="6" class="shadcn-empty">No persisted runtime policies recorded yet.</td>
              </tr>
            </tbody>
          </table>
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
      color: var(--text-primary);
    }
    .shadcn-card-desc {
      margin: 0 0 14px;
      font-size: 0.8125rem;
      color: var(--text-secondary);
      line-height: 1.45;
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
    .shadcn-form-group {
      margin-bottom: 12px;
      display: flex;
      flex-direction: column;
      gap: 6px;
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
    }
    .shadcn-btn-row {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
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
      background: var(--text-primary);
      color: var(--text-inverse);
    }
    .shadcn-btn-destructive {
      background: var(--accent-red);
      color: #FFFFFF;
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
    .shadcn-saved-note {
      font-size: 0.8125rem;
      color: var(--accent-green);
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
    .shadcn-badge-danger {
      background: var(--accent-red-subtle);
      color: var(--accent-red);
      border-color: var(--accent-red-border);
    }
    .shadcn-badge-success {
      background: var(--accent-green-subtle);
      color: var(--accent-green);
      border-color: var(--accent-green-border);
    }
    .shadcn-alert-destructive {
      padding: 10px 14px;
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
    }
    .shadcn-table th {
      color: var(--text-secondary);
      font-weight: 500;
    }
    .shadcn-mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.75rem;
    }
    .shadcn-empty {
      text-align: center;
      color: var(--text-muted);
      padding: 20px;
    }
  `]
})
export class PolicyKillSwitchComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  readonly status = signal<PolicyControlStatus | null>(null);
  readonly loading = signal<boolean>(false);
  readonly toggling = signal<boolean>(false);
  readonly rollingBack = signal<boolean>(false);
  readonly errorMessage = signal<string | null>(null);
  readonly lastRollback = signal<PolicyRollbackResult | null>(null);

  killSwitchReason = '';

  ngOnInit(): void {
    this.loadStatus();
  }

  loadStatus(): void {
    this.loading.set(true);
    this.errorMessage.set(null);
    this.api.getPolicyControlStatus().subscribe({
      next: (data) => {
        this.status.set(data);
        this.loading.set(false);
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to load policy control status.');
        this.loading.set(false);
      }
    });
  }

  setKillSwitch(shadowAuditOnly: boolean): void {
    this.toggling.set(true);
    this.errorMessage.set(null);
    this.api.togglePolicyKillSwitch(shadowAuditOnly, this.killSwitchReason.trim() || 'Operator override').subscribe({
      next: (updated) => {
        this.status.set(updated);
        this.toggling.set(false);
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to toggle kill-switch.');
        this.toggling.set(false);
      }
    });
  }

  rollbackRule(ruleId: string): void {
    this.rollingBack.set(true);
    this.errorMessage.set(null);
    this.api.rollbackPolicyRule(ruleId, 'Rolled back via Kill-Switch Console').subscribe({
      next: (res) => {
        this.lastRollback.set(res);
        this.rollingBack.set(false);
        this.loadStatus();
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to rollback policy rule.');
        this.rollingBack.set(false);
      }
    });
  }
}
