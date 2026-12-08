import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { SecurityApiService } from '../../core/services/security-api.service';
import { MeshAttestationResult, MeshMtlsStatus } from '../../core/models/security.models';

@Component({
  selector: 'app-zero-trust-mesh',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="shadcn-page">
      <header class="shadcn-header">
        <div>
          <h1 class="shadcn-title">Zero-Trust East-West mTLS Mesh</h1>
          <p class="shadcn-subtitle">
            Istio Strict PeerAuthentication, SPIFFE workload identity attestation, and XFCC header verification.
          </p>
        </div>
        <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="loadStatus()" [disabled]="loading()">
          {{ loading() ? 'Refreshing...' : 'Refresh Mesh Status' }}
        </button>
      </header>

      <div *ngIf="errorMessage()" class="shadcn-alert-destructive" role="alert">
        <span>{{ errorMessage() }}</span>
      </div>

      <!-- KPI Cards -->
      <section class="shadcn-grid-4" aria-label="Mesh mTLS Metrics">
        <div class="shadcn-card">
          <div class="shadcn-card-label">Mesh mTLS Mode</div>
          <div class="shadcn-card-value">
            <span class="shadcn-badge" [class.shadcn-badge-success]="status()?.strictMtlsEnabled">
              {{ status()?.strictMtlsEnabled ? 'STRICT' : 'PERMISSIVE' }}
            </span>
          </div>
          <div class="shadcn-card-hint">Domain: {{ status()?.trustDomain || 'cluster.local' }}</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Attestations Checked</div>
          <div class="shadcn-card-value">{{ status()?.totalChecked ?? 0 }}</div>
          <div class="shadcn-card-hint">Prefix: {{ status()?.allowedSpiffePrefix || 'spiffe://cluster.local/ns/aegis/sa/' }}</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Verified Peers</div>
          <div class="shadcn-card-value shadcn-text-success">{{ status()?.verifiedCount ?? 0 }}</div>
          <div class="shadcn-card-hint">{{ status()?.verifiedPeers?.length ?? 0 }} active service identities</div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-label">Rejected Untrusted</div>
          <div class="shadcn-card-value shadcn-text-danger">{{ status()?.rejectedCount ?? 0 }}</div>
          <div class="shadcn-card-hint">Blocked with 403 Forbidden</div>
        </div>
      </section>

      <!-- XFCC / SPIFFE Probe -->
      <section class="shadcn-card">
        <div class="shadcn-card-header">
          <h2 class="shadcn-card-title">XFCC &amp; SPIFFE SAN Attestation Probe</h2>
          <span class="shadcn-badge">Zero-Trust Boundary</span>
        </div>
        <p class="shadcn-card-desc">
          Evaluate an Envoy <code>X-Forwarded-Client-Cert</code> (XFCC) or <code>X-Spiffe-Id</code> header against the trusted workload prefix.
        </p>
        <div class="shadcn-input-row">
          <input
            id="xfccInput"
            type="text"
            class="shadcn-input shadcn-mono"
            [(ngModel)]="probeXfcc"
            placeholder="By=spiffe://cluster.local/ns/aegis/sa/customer-service;URI=spiffe://cluster.local/ns/aegis/sa/aegis-gateway"
          />
          <button type="button" class="shadcn-btn shadcn-btn-primary" (click)="runXfccProbe()" [disabled]="probing()">
            {{ probing() ? 'Verifying...' : 'Verify Identity' }}
          </button>
        </div>

        <div *ngIf="probeResult()" class="shadcn-result-box" [class.blocked]="!probeResult()?.allowed">
          <div class="shadcn-result-header">
            <span class="shadcn-badge" [class.shadcn-badge-danger]="!probeResult()?.allowed" [class.shadcn-badge-success]="probeResult()?.allowed">
              {{ probeResult()?.allowed ? 'VERIFIED' : 'REJECTED' }}
            </span>
            <span class="shadcn-code-pill">{{ probeResult()?.code }}</span>
          </div>
          <p class="shadcn-result-reason">{{ probeResult()?.reason }}</p>
          <div *ngIf="probeResult()?.spiffeId" class="shadcn-meta-line">
            SPIFFE ID: <code>{{ probeResult()?.spiffeId }}</code>
          </div>
        </div>
      </section>

      <!-- Verified Peers & Rejections -->
      <section class="shadcn-grid-2">
        <div class="shadcn-card">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">Verified East-West Peers</h2>
            <span class="shadcn-badge">{{ status()?.verifiedPeers?.length ?? 0 }} peers</span>
          </div>
          <div class="shadcn-table-wrap">
            <table class="shadcn-table">
              <thead>
                <tr>
                  <th>SPIFFE Identity</th>
                  <th>Verified Calls</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                <tr *ngFor="let peer of status()?.verifiedPeers">
                  <td class="shadcn-mono">{{ peer.spiffeId }}</td>
                  <td>{{ peer.verifiedCalls }}</td>
                  <td class="shadcn-mono">{{ peer.lastSeenAt }}</td>
                </tr>
                <tr *ngIf="!status()?.verifiedPeers?.length">
                  <td colspan="3" class="shadcn-empty">No verified east-west SPIFFE peers recorded yet.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="shadcn-card">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">Recent mTLS Rejections</h2>
            <span class="shadcn-badge">{{ status()?.recentRejections?.length ?? 0 }} events</span>
          </div>
          <div class="shadcn-table-wrap">
            <table class="shadcn-table">
              <thead>
                <tr>
                  <th>Code</th>
                  <th>SPIFFE ID</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                <tr *ngFor="let rej of status()?.recentRejections">
                  <td><span class="shadcn-badge shadcn-badge-danger">{{ rej.code }}</span></td>
                  <td class="shadcn-mono">{{ rej.spiffeId }}</td>
                  <td class="shadcn-mono">{{ rej.timestamp }}</td>
                </tr>
                <tr *ngIf="!status()?.recentRejections?.length">
                  <td colspan="3" class="shadcn-empty">No untrusted east-west attestation failures recorded.</td>
                </tr>
              </tbody>
            </table>
          </div>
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
    .shadcn-grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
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
      word-break: break-all;
    }
    .shadcn-text-danger { color: var(--accent-red); }
    .shadcn-text-success { color: var(--accent-green); }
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
    .shadcn-result-box {
      margin-top: 14px;
      padding: 12px;
      border-radius: 6px;
      border: 1px solid var(--border-default);
      background: var(--bg-muted);
    }
    .shadcn-result-box.blocked {
      border-color: var(--accent-red-border);
      background: var(--accent-red-subtle);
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
      color: var(--text-secondary);
    }
    .shadcn-result-reason {
      margin: 0;
      font-size: 0.8125rem;
      color: var(--text-primary);
    }
    .shadcn-meta-line {
      margin-top: 6px;
      font-size: 0.75rem;
      color: var(--text-secondary);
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
export class ZeroTrustMeshComponent implements OnInit {
  private readonly api = inject(SecurityApiService);

  readonly status = signal<MeshMtlsStatus | null>(null);
  readonly loading = signal<boolean>(false);
  readonly errorMessage = signal<string | null>(null);

  probeXfcc = '';
  readonly probing = signal<boolean>(false);
  readonly probeResult = signal<MeshAttestationResult | null>(null);

  ngOnInit(): void {
    this.loadStatus();
  }

  loadStatus(): void {
    this.loading.set(true);
    this.errorMessage.set(null);
    this.api.getMeshMtlsStatus().subscribe({
      next: (data) => {
        this.status.set(data);
        this.loading.set(false);
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'Failed to load Zero-Trust Mesh mTLS status.');
        this.loading.set(false);
      }
    });
  }

  runXfccProbe(): void {
    if (!this.probeXfcc.trim()) {
      return;
    }
    this.probing.set(true);
    this.api.verifyMeshXfcc(this.probeXfcc.trim()).subscribe({
      next: (res) => {
        this.probeResult.set(res);
        this.probing.set(false);
        this.loadStatus();
      },
      error: (err) => {
        this.errorMessage.set(err?.detail || 'XFCC attestation probe failed.');
        this.probing.set(false);
      }
    });
  }
}
