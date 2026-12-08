import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { SecurityApiService } from '../../core/services/security-api.service';
import { AuditLedgerSummary, ChainVerificationResult, KeyRotationStatus } from '../../core/models/security.models';

@Component({
  selector: 'app-audit-chain-verifier',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="shadcn-page">
      <header class="shadcn-header">
        <div>
          <h1 class="shadcn-title">Tamper-Evident Audit Ledger &amp; Key Rotation</h1>
          <p class="shadcn-subtitle">
            Cryptographic SHA-256 hash-chained administrative ledger, PII/secret sanitization, and dual-key HMAC rotation.
          </p>
        </div>
        <div class="shadcn-header-actions">
          <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="loadLedger()" [disabled]="loading()">
            {{ loading() ? 'Refreshing...' : 'Refresh Ledger' }}
          </button>
          <button type="button" class="shadcn-btn shadcn-btn-primary" (click)="runVerification()" [disabled]="verifying()">
            {{ verifying() ? 'Verifying...' : 'Verify SHA-256 Chain' }}
          </button>
        </div>
      </header>

      <div *ngIf="errorMessage()" class="shadcn-alert-destructive" role="alert">
        <span>{{ errorMessage() }}</span>
      </div>

      <!-- KPI Cards -->
      <section class="shadcn-grid-4" aria-label="Audit Chain Metrics">
        <div class="shadcn-card">
          <div class="shadcn-card-label">Chain Integrity</div>
          <div class="shadcn-card-value">
            <span
              class="shadcn-badge"
              [class.shadcn-badge-success]="verification()?.status === 'INTACT'"
              [class.shadcn-badge-danger]="verification()?.status === 'TAMPER_DETECTED'"
            >
              {{ verification()?.status || 'INTACT' }}
            </span>
          </div>
          <div class="shadcn-card-hint">{{ verification()?.message || 'Hash chain verified' }}</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Verified Blocks</div>
          <div class="shadcn-card-value">{{ verification()?.verifiedCount ?? 0 }} / {{ verification()?.totalEntries ?? 0 }}</div>
          <div class="shadcn-card-hint">Sequential SHA-256 entries</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Signing Key Version</div>
          <div class="shadcn-card-value">v{{ rotationStatus()?.keyVersion ?? 1 }}</div>
          <div class="shadcn-card-hint">
            Grace window: {{ rotationStatus()?.graceWindowActive ? 'ACTIVE' : 'INACTIVE' }}
          </div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Latest Chain Digest</div>
          <div class="shadcn-card-hash shadcn-mono">{{ verification()?.latestHash || '—' }}</div>
          <div class="shadcn-card-hint">SHA-256 head hash</div>
        </div>
      </section>

      <!-- Zero-Downtime Key Rotation Card -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">Zero-Downtime Internal HMAC Key Rotation</h2>
          <span class="shadcn-badge">SECURITY_ADMIN</span>
        </div>
        <p class="shadcn-card-desc">
          Promote a new internal trust signing key while keeping the previous key active in the dual-key verification grace window.
        </p>
        <div class="shadcn-input-row">
          <input
            id="newSecretInput"
            type="password"
            class="shadcn-input"
            [(ngModel)]="newSecret"
            placeholder="Enter new signing secret (min 16 characters)"
          />
          <button type="button" class="shadcn-btn shadcn-btn-primary" (click)="rotateKey()" [disabled]="rotating()">
            {{ rotating() ? 'Rotating...' : 'Rotate Signing Key' }}
          </button>
        </div>
        <div *ngIf="rotationMessage()" class="shadcn-saved-note">{{ rotationMessage() }}</div>
      </section>

      <!-- Immutable Audit Ledger Table -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">Immutable Audit Ledger Entries</h2>
          <span class="shadcn-badge">{{ ledger()?.entries?.length ?? 0 }} recent entries</span>
        </div>
        <div class="shadcn-table-wrap">
          <table class="shadcn-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Sanitized Summary</th>
                <th>Entry Hash</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let entry of ledger()?.entries">
                <td class="shadcn-mono">#{{ entry.seqIndex }}</td>
                <td>{{ entry.actor }}</td>
                <td><span class="shadcn-badge">{{ entry.action }}</span></td>
                <td class="shadcn-mono">{{ entry.target }}</td>
                <td>{{ entry.payloadSummary }}</td>
                <td class="shadcn-mono">{{ entry.entryHash | slice:0:16 }}...</td>
                <td class="shadcn-mono">{{ entry.createdAtIso }}</td>
              </tr>
              <tr *ngIf="!ledger()?.entries?.length">
                <td colspan="7" class="shadcn-empty">No audit ledger entries recorded yet.</td>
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
    .shadcn-header-actions {
      display: flex;
      gap: 8px;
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
    .shadcn-card-hash {
      margin-top: 8px;
      font-size: 0.75rem;
      color: var(--text-primary);
      word-break: break-all;
    }
    .shadcn-card-hint {
      margin-top: 4px;
      font-size: 0.75rem;
      color: var(--text-muted);
    }
    .shadcn-input-row {
      display: flex;
      gap: 8px;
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
    .shadcn-btn-outline {
      background: var(--bg-card);
      border-color: var(--border-default);
      color: var(--text-primary);
    }
    .shadcn-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .shadcn-saved-note {
      margin-top: 10px;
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
export class AuditChainVerifierComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  readonly ledger = signal<AuditLedgerSummary | null>(null);
  readonly verification = signal<ChainVerificationResult | null>(null);
  readonly rotationStatus = signal<KeyRotationStatus | null>(null);
  readonly loading = signal<boolean>(false);
  readonly verifying = signal<boolean>(false);
  readonly rotating = signal<boolean>(false);
  readonly errorMessage = signal<string | null>(null);
  readonly rotationMessage = signal<string | null>(null);

  newSecret = '';

  ngOnInit(): void {
    this.loadLedger();
    this.loadRotationStatus();
  }

  loadLedger(): void {
    this.loading.set(true);
    this.errorMessage.set(null);
    this.api.getAuditLedger().subscribe({
      next: (data) => {
        this.ledger.set(data);
        this.verification.set(data.verification);
        this.loading.set(false);
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to load audit ledger.');
        this.loading.set(false);
      }
    });
  }

  loadRotationStatus(): void {
    this.api.getKeyRotationStatus().subscribe({
      next: (status) => this.rotationStatus.set(status),
      error: () => {
        // Non-admin analysts may not have rotation-status access; ignore gracefully
      }
    });
  }

  runVerification(): void {
    this.verifying.set(true);
    this.api.verifyAuditChain().subscribe({
      next: (res) => {
        this.verification.set(res);
        this.verifying.set(false);
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Chain verification failed.');
        this.verifying.set(false);
      }
    });
  }

  rotateKey(): void {
    if (!this.newSecret || this.newSecret.trim().length < 16) {
      this.errorMessage.set('New signing secret must be at least 16 characters.');
      return;
    }
    this.rotating.set(true);
    this.errorMessage.set(null);
    this.rotationMessage.set(null);
    this.api.rotateSigningKey(this.newSecret.trim()).subscribe({
      next: (status) => {
        this.rotationStatus.set(status);
        this.newSecret = '';
        this.rotating.set(false);
        this.rotationMessage.set(`Rotated to key v${status.keyVersion} (grace window active).`);
        this.loadLedger();
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Key rotation failed.');
        this.rotating.set(false);
      }
    });
  }
}
