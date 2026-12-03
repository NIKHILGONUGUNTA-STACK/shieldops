import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { SecurityApiService } from '../../core/services/security-api.service';
import { ValidationDecision, ValidationSummary } from '../../core/models/security.models';

@Component({
  selector: 'app-schema-validation-guard',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="shadcn-page">
      <!-- Page Header -->
      <header class="shadcn-header">
        <div>
          <h1 class="shadcn-title">Schema &amp; SSRF Guard</h1>
          <p class="shadcn-subtitle">
            Inline gateway payload validation, mass-assignment prevention, and outbound SSRF defense telemetry.
          </p>
        </div>
        <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="loadSummary()" [disabled]="loading()">
          {{ loading() ? 'Refreshing...' : 'Refresh Telemetry' }}
        </button>
      </header>

      <!-- Error Alert -->
      <div *ngIf="errorMessage()" class="shadcn-alert shadcn-alert-destructive" role="alert">
        <span>{{ errorMessage() }}</span>
      </div>

      <!-- KPI Summary Cards (Shadcn Card Grid) -->
      <section class="shadcn-grid-4" aria-label="Validation Metrics">
        <div class="shadcn-card">
          <div class="shadcn-card-label">Payloads Validated</div>
          <div class="shadcn-card-value">{{ summary()?.totalPayloadsValidated ?? 0 }}</div>
          <div class="shadcn-card-hint">Inline JSON mutating requests</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Mass-Assignment Blocked</div>
          <div class="shadcn-card-value shadcn-text-danger">{{ summary()?.massAssignmentBlocked ?? 0 }}</div>
          <div class="shadcn-card-hint">Privileged field tampering</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">SSRF URLs Checked</div>
          <div class="shadcn-card-value">{{ summary()?.totalUrlsChecked ?? 0 }}</div>
          <div class="shadcn-card-hint">Webhook &amp; callback inspection</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">SSRF Blocked</div>
          <div class="shadcn-card-value shadcn-text-danger">{{ summary()?.ssrfBlockedCount ?? 0 }}</div>
          <div class="shadcn-card-hint">Metadata &amp; RFC-1918 targets</div>
        </div>
      </section>

      <!-- Interactive Guardrail Testers -->
      <section class="shadcn-grid-2">
        <!-- SSRF URL Probe Card -->
        <div class="shadcn-card">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">SSRF URL Guard Probe</h2>
            <span class="shadcn-badge">Outbound Egress</span>
          </div>
          <p class="shadcn-card-desc">
            Verify whether a webhook, callback, or redirect URI passes RFC-1918, loopback, and cloud metadata checks.
          </p>
          <div class="shadcn-form-group">
            <label class="shadcn-label" for="ssrfUrlInput">Target URL</label>
            <div class="shadcn-input-row">
              <input
                id="ssrfUrlInput"
                type="text"
                class="shadcn-input"
                [(ngModel)]="probeUrl"
                placeholder="https://api.example.com/webhook"
              />
              <button type="button" class="shadcn-btn shadcn-btn-primary" (click)="runUrlProbe()" [disabled]="probingUrl()">
                {{ probingUrl() ? 'Checking...' : 'Evaluate' }}
              </button>
            </div>
          </div>

          <div *ngIf="urlDecision()" class="shadcn-result-box" [class.blocked]="!urlDecision()?.allowed">
            <div class="shadcn-result-header">
              <span class="shadcn-badge" [class.shadcn-badge-danger]="!urlDecision()?.allowed" [class.shadcn-badge-success]="urlDecision()?.allowed">
                {{ urlDecision()?.allowed ? 'ALLOWED' : 'BLOCKED' }}
              </span>
              <span class="shadcn-code-pill">{{ urlDecision()?.violationCode }}</span>
            </div>
            <p class="shadcn-result-reason">{{ urlDecision()?.reason }}</p>
          </div>
        </div>

        <!-- Inline Payload & Mass-Assignment Probe Card -->
        <div class="shadcn-card">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">Inline Payload &amp; Mass-Assignment Probe</h2>
            <span class="shadcn-badge">Ingress Filter</span>
          </div>
          <p class="shadcn-card-desc">
            Simulate an incoming JSON request against mass-assignment field rules and embedded SSRF URL checks.
          </p>
          <div class="shadcn-form-group">
            <label class="shadcn-label" for="payloadPathInput">Request Path</label>
            <input
              id="payloadPathInput"
              type="text"
              class="shadcn-input"
              [(ngModel)]="probePath"
              placeholder="/api/v1/customers"
            />
          </div>
          <div class="shadcn-form-group">
            <label class="shadcn-label" for="payloadBodyInput">JSON Body</label>
            <textarea
              id="payloadBodyInput"
              rows="3"
              class="shadcn-textarea"
              [(ngModel)]="probeBody"
            ></textarea>
          </div>
          <button type="button" class="shadcn-btn shadcn-btn-primary" (click)="runPayloadProbe()" [disabled]="probingPayload()">
            {{ probingPayload() ? 'Validating...' : 'Validate Payload' }}
          </button>

          <div *ngIf="payloadDecision()" class="shadcn-result-box" [class.blocked]="!payloadDecision()?.allowed">
            <div class="shadcn-result-header">
              <span class="shadcn-badge" [class.shadcn-badge-danger]="!payloadDecision()?.allowed" [class.shadcn-badge-success]="payloadDecision()?.allowed">
                {{ payloadDecision()?.allowed ? 'ALLOWED' : 'BLOCKED' }}
              </span>
              <span class="shadcn-code-pill">{{ payloadDecision()?.violationCode }}</span>
            </div>
            <p class="shadcn-result-reason">{{ payloadDecision()?.reason }}</p>
            <div *ngIf="payloadDecision()?.blockedFields?.length" class="shadcn-meta-line">
              Blocked fields: <code>{{ payloadDecision()?.blockedFields?.join(', ') }}</code>
            </div>
          </div>
        </div>
      </section>

      <!-- Recent Blocked Violations Table -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">Recent Blocked Violations</h2>
          <span class="shadcn-badge">{{ summary()?.recentViolations?.length ?? 0 }} events</span>
        </div>
        <div class="shadcn-table-wrap">
          <table class="shadcn-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Path</th>
                <th>Violation Code</th>
                <th>Blocked Details</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let item of summary()?.recentViolations">
                <td class="shadcn-mono">{{ item.timestamp }}</td>
                <td class="shadcn-mono">{{ item.path }}</td>
                <td><span class="shadcn-badge shadcn-badge-danger">{{ item.violationCode }}</span></td>
                <td class="shadcn-mono">
                  {{ (item.blockedFields?.length ? item.blockedFields?.join(', ') : item.blockedUrls?.join(', ')) || '—' }}
                </td>
              </tr>
              <tr *ngIf="!summary()?.recentViolations?.length">
                <td colspan="4" class="shadcn-empty">No blocked schema or SSRF violations recorded yet.</td>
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
    .shadcn-form-group {
      margin-bottom: 12px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .shadcn-label {
      font-size: 0.8125rem;
      font-weight: 500;
      color: #334155;
    }
    .shadcn-input-row {
      display: flex;
      gap: 8px;
    }
    .shadcn-input, .shadcn-textarea {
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
    .shadcn-textarea {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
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
    .shadcn-result-reason {
      margin: 0;
      font-size: 0.8125rem;
      color: #1E293B;
    }
    .shadcn-meta-line {
      margin-top: 6px;
      font-size: 0.75rem;
      color: #475569;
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
export class SchemaValidationGuardComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  readonly summary = signal<ValidationSummary | null>(null);
  readonly loading = signal<boolean>(false);
  readonly errorMessage = signal<string | null>(null);

  probeUrl = 'http://169.254.169.254/latest/meta-data/';
  readonly probingUrl = signal<boolean>(false);
  readonly urlDecision = signal<ValidationDecision | null>(null);

  probePath = '/api/v1/customers';
  probeBody = '{"name":"Alice","role":"ADMIN"}';
  readonly probingPayload = signal<boolean>(false);
  readonly payloadDecision = signal<ValidationDecision | null>(null);

  ngOnInit(): void {
    this.loadSummary();
  }

  loadSummary(): void {
    this.loading.set(true);
    this.errorMessage.set(null);
    this.api.getValidationSummary().subscribe({
      next: (data) => {
        this.summary.set(data);
        this.loading.set(false);
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to load validation telemetry.');
        this.loading.set(false);
      }
    });
  }

  runUrlProbe(): void {
    if (!this.probeUrl.trim()) {
      return;
    }
    this.probingUrl.set(true);
    this.api.testSsrfUrl(this.probeUrl.trim()).subscribe({
      next: (decision) => {
        this.urlDecision.set(decision);
        this.probingUrl.set(false);
        this.loadSummary();
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'SSRF probe failed.');
        this.probingUrl.set(false);
      }
    });
  }

  runPayloadProbe(): void {
    this.probingPayload.set(true);
    this.api.testValidationPayload(this.probePath.trim() || '/api/v1/customers', this.probeBody).subscribe({
      next: (decision) => {
        this.payloadDecision.set(decision);
        this.probingPayload.set(false);
        this.loadSummary();
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Payload validation probe failed.');
        this.probingPayload.set(false);
      }
    });
  }
}
