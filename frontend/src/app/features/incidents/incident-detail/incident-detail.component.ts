import { Component, OnInit, HostListener, inject, signal, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityApiService } from '../../../core/services/security-api.service';
import { AuthService } from '../../../core/auth/auth.service';
import {
  IncidentResponse,
  EvidenceResponse,
  IncidentStatusHistoryResponse,
  PolicyDecisionResponse,
  AdaptivePolicyDecisionResponse,
  SoarTicket,
  WafBanRule,
  IncidentStatus,
  ProblemDetail
} from '../../../core/models/security.models';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';
import { StatusBadgeComponent } from '../../../shared/components/status-badge/status-badge.component';
import { LoadingSpinnerComponent } from '../../../shared/components/loading-spinner/loading-spinner.component';

@Component({
  selector: 'app-incident-detail',
  standalone: true,
  imports: [
    CommonModule,
    RouterLink,
    FormsModule,
    SeverityBadgeComponent,
    StatusBadgeComponent,
    LoadingSpinnerComponent
  ],
  template: `
    <div class="shadcn-page">
      <!-- Top Header -->
      <header class="shadcn-header">
        <div>
          <a routerLink="/incidents" class="shadcn-back-link">← Incident Queue</a>
          <h1 class="shadcn-title">
            Incident <span class="shadcn-mono">{{ incident()?.incidentFingerprint || incidentId() }}</span>
          </h1>
          <p class="shadcn-subtitle">
            Forensic correlation trail, contributing evidence, SOAR containment actions, and lifecycle audit history.
          </p>
        </div>

        <div class="shadcn-header-actions" *ngIf="incident() as inc">
          <button type="button" (click)="openStatusModal()" class="shadcn-btn shadcn-btn-primary">
            Transition Status
          </button>
          <button type="button" (click)="refresh()" class="shadcn-btn shadcn-btn-outline" [disabled]="loading()">
            {{ loading() ? 'Refreshing...' : 'Refresh' }}
          </button>
        </div>
      </header>

      <app-loading-spinner *ngIf="loading()" message="Loading incident investigation workspace..."></app-loading-spinner>

      <div *ngIf="error()" class="error-panel shadcn-alert-destructive" role="alert">
        <div>{{ error()?.detail || 'Incident could not be found or access is unauthorized.' }}</div>
        <a routerLink="/incidents" class="shadcn-btn shadcn-btn-outline" style="margin-top: 10px;">← Return to Incident Queue</a>
      </div>

      <div *ngIf="!loading() && incident() as inc" class="shadcn-stack">
        <!-- Identity & SOAR Containment Card -->
        <section class="shadcn-card">
          <div class="shadcn-identity-top">
            <div class="shadcn-tags">
              <app-severity-badge [severity]="inc.severity"></app-severity-badge>
              <app-status-badge [status]="inc.status"></app-status-badge>
              <span class="shadcn-badge">{{ inc.threatCategory }}</span>
              <span class="shadcn-mono shadcn-muted">Rule: {{ inc.ruleId }} (v{{ inc.ruleVersion }})</span>
            </div>
            <span class="shadcn-mono shadcn-muted">ID: {{ inc.id }}</span>
          </div>

          <p class="shadcn-summary">{{ inc.summary }}</p>

          <div class="shadcn-grid-4">
            <div class="shadcn-meta-box">
              <div class="shadcn-meta-label">Target Entity</div>
              <div class="shadcn-meta-val shadcn-mono">{{ inc.targetEntityType }} : {{ inc.targetEntityValue }}</div>
              <div class="shadcn-chips" style="margin-top: 6px;">
                <a [routerLink]="['/events']" [queryParams]="eventsQueryParams()" class="shadcn-chip shadcn-mono">
                  Events ↗
                </a>
                <a [routerLink]="['/threat-graph']" class="shadcn-chip shadcn-mono">
                  Threat Graph ↗
                </a>
              </div>
            </div>
            <div class="shadcn-meta-box">
              <div class="shadcn-meta-label">Correlated Events</div>
              <div class="shadcn-meta-val shadcn-mono">{{ inc.eventCount | number }} requests</div>
            </div>
            <div class="shadcn-meta-box">
              <div class="shadcn-meta-label">First Detected</div>
              <div class="shadcn-meta-val shadcn-mono shadcn-muted">{{ formatDateTime(inc.firstDetectedAt) }}</div>
            </div>
            <div class="shadcn-meta-box">
              <div class="shadcn-meta-label">Last Active</div>
              <div class="shadcn-meta-val shadcn-mono shadcn-muted">{{ formatDateTime(inc.lastEventAt) }}</div>
            </div>
          </div>

          <!-- Production SOAR Containment Bar -->
          <div class="shadcn-soar-bar">
            <span class="shadcn-label">SOAR Response Actions</span>
            <div class="shadcn-btn-row">
              <button
                *ngIf="isIpEntity()"
                type="button"
                class="shadcn-btn shadcn-btn-destructive"
                (click)="openSoarModal('BAN_IP')"
                [disabled]="soarBusy()"
              >
                Ban Target IP
              </button>
              <button
                *ngIf="isSubjectEntity()"
                type="button"
                class="shadcn-btn shadcn-btn-destructive"
                (click)="openSoarModal('REVOKE_SUBJECT')"
                [disabled]="soarBusy()"
              >
                Revoke Subject Tokens
              </button>
              <button
                type="button"
                class="shadcn-btn shadcn-btn-outline"
                (click)="openSoarModal('CREATE_TICKET')"
                [disabled]="soarBusy()"
              >
                Create SOAR Ticket
              </button>
            </div>
          </div>

          <div *ngIf="soarActionMessage()" class="shadcn-alert-success">{{ soarActionMessage() }}</div>
          <div *ngIf="soarActionError()" class="shadcn-alert-destructive" style="margin-top: 10px;">{{ soarActionError() }}</div>

          <div *ngIf="linkedTickets().length > 0 || activeBans().length > 0" class="shadcn-soar-links">
            <div *ngIf="linkedTickets().length > 0" class="shadcn-meta-row">
              <span class="shadcn-label">Linked SOAR Tickets ({{ linkedTickets().length }}):</span>
              <span *ngFor="let t of linkedTickets()" class="shadcn-badge shadcn-mono">
                {{ t.externalSystem }}: {{ t.externalTicketId }} ({{ t.status }})
              </span>
            </div>
            <div *ngIf="activeBans().length > 0" class="shadcn-meta-row">
              <span class="shadcn-label">Active WAF Bans ({{ activeBans().length }}):</span>
              <span *ngFor="let b of activeBans()" class="shadcn-badge shadcn-mono">
                {{ b.ipOrCidr }}
              </span>
            </div>
          </div>
        </section>

        <!-- Two Column Forensics Grid -->
        <div class="shadcn-grid-2">
          <!-- Left: Evidence & Policy Decisions -->
          <div class="shadcn-stack">
            <section class="shadcn-card">
              <div class="shadcn-card-header">
                <h2 class="shadcn-card-title">Contributing Evidence &amp; Rules ({{ evidence().length }})</h2>
                <span class="shadcn-badge">Forensic Trail</span>
              </div>

              <div *ngIf="evidence().length === 0" class="shadcn-empty">
                No granular evidence entries linked to this incident.
              </div>

              <div *ngFor="let ev of evidence()" class="shadcn-subcard">
                <div class="shadcn-subcard-head">
                  <span class="shadcn-mono">{{ ev.ruleId }} (v{{ ev.ruleVersion }})</span>
                  <div class="shadcn-tags">
                    <span class="shadcn-badge">Confidence: {{ (ev.confidenceScore * 100).toFixed(0) }}%</span>
                    <app-severity-badge [severity]="ev.severity"></app-severity-badge>
                  </div>
                </div>
                <p class="shadcn-subcard-text">{{ ev.triggerCondition }}</p>
                <div class="shadcn-meta-row shadcn-muted">
                  <span>MITRE ATT&amp;CK: <strong class="shadcn-mono">{{ ev.mitreTechnique || 'Unmapped' }}</strong></span>
                  <span>Distinct targets: <strong class="shadcn-mono">{{ ev.distinctResourcesCount }}</strong></span>
                </div>

                <div *ngIf="ev.contributingEventIds && ev.contributingEventIds.length > 0" class="shadcn-chip-group">
                  <div class="shadcn-meta-label">Contributing Telemetry ({{ ev.contributingEventIds.length }})</div>
                  <div class="shadcn-chips">
                    <a
                      *ngFor="let evtId of ev.contributingEventIds"
                      [routerLink]="['/events']"
                      [queryParams]="{ correlationId: evtId }"
                      class="shadcn-chip shadcn-mono"
                    >
                      {{ truncate(evtId, 16) }} ↗
                    </a>
                  </div>
                </div>
              </div>
            </section>

            <section class="shadcn-card">
              <div class="shadcn-card-header">
                <h2 class="shadcn-card-title">Policy Recommendations ({{ policyDecisions().length }})</h2>
                <div class="shadcn-tags">
                  <button
                    type="button"
                    class="shadcn-btn shadcn-btn-outline"
                    style="padding: 4px 10px; font-size: 0.75rem;"
                    (click)="evaluatePolicy()"
                    [disabled]="evaluatingPolicy()"
                  >
                    {{ evaluatingPolicy() ? 'Evaluating...' : 'Evaluate Adaptive Policy' }}
                  </button>
                  <span class="shadcn-badge">Policy Engine</span>
                </div>
              </div>

              <div *ngIf="adaptiveEvaluation() as evalRes" class="shadcn-subcard" style="margin-bottom: 10px; border-color: var(--accent-green-border);">
                <div class="shadcn-subcard-head">
                  <span class="shadcn-mono">Adaptive Action: {{ evalRes.recommendedAction }}</span>
                  <span class="shadcn-badge">{{ evalRes.status }} · {{ evalRes.riskLevel }}</span>
                </div>
                <p class="shadcn-subcard-text">{{ evalRes.rationale }}</p>
              </div>

              <div *ngIf="policyDecisions().length === 0" class="shadcn-empty">
                No active policy decisions generated for this incident.
              </div>

              <div *ngFor="let pol of policyDecisions()" class="shadcn-subcard">
                <div class="shadcn-subcard-head">
                  <span class="shadcn-mono">Recommended: {{ pol.recommendedAction }}</span>
                  <span class="shadcn-badge">{{ pol.enforcementLevel }}</span>
                </div>
                <div *ngIf="pol.policyRule" class="shadcn-muted shadcn-mono" style="font-size: 0.75rem; margin-bottom: 4px;">
                  Rule: {{ pol.policyRule }}
                </div>
                <p *ngIf="pol.rationale || pol.reason" class="shadcn-subcard-text">{{ pol.rationale || pol.reason }}</p>
                <div class="shadcn-muted shadcn-mono" style="font-size: 0.75rem;">
                  Evaluated {{ formatDateTime(pol.decidedAt || pol.createdAt) }}<ng-container *ngIf="pol.confidenceScore !== undefined && pol.confidenceScore !== null"> · Confidence {{ (pol.confidenceScore * 100).toFixed(0) }}%</ng-container>
                </div>
              </div>
            </section>
          </div>

          <!-- Right: Lifecycle History -->
          <section class="shadcn-card">
            <div class="shadcn-card-header">
              <h2 class="shadcn-card-title">Status Lifecycle Audit History</h2>
              <span class="shadcn-badge">{{ history().length }} transitions</span>
            </div>

            <div *ngIf="history().length === 0" class="shadcn-empty">
              Incident remains in initial detection state. No analyst transitions recorded yet.
            </div>

            <div class="shadcn-timeline">
              <div *ngFor="let item of history()" class="shadcn-subcard">
                <div class="shadcn-subcard-head">
                  <div class="shadcn-tags">
                    <app-status-badge [status]="item.previousStatus"></app-status-badge>
                    <span class="shadcn-muted">→</span>
                    <app-status-badge [status]="item.newStatus"></app-status-badge>
                  </div>
                  <span class="shadcn-mono shadcn-muted">{{ formatDateTime(item.changedAt) }}</span>
                </div>
                <div class="shadcn-meta-row">
                  <span>Analyst: <span class="shadcn-mono">{{ item.changedBy }}</span></span>
                </div>
                <p class="shadcn-subcard-text" style="margin-top: 6px;">{{ item.changeReason }}</p>
              </div>
            </div>
          </section>
        </div>
      </div>

      <!-- SOAR Confirmation & Ticket Modal -->
      <div *ngIf="pendingSoarAction() as action" class="shadcn-modal-backdrop" (click)="closeSoarModal()">
        <div class="shadcn-modal" (click)="$event.stopPropagation()" role="dialog" aria-modal="true">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">
              {{
                action === 'BAN_IP'
                  ? 'Confirm Dynamic WAF IP Ban'
                  : action === 'REVOKE_SUBJECT'
                    ? 'Confirm Subject Token Revocation'
                    : 'Create SOAR Escalation Ticket'
              }}
            </h2>
            <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="closeSoarModal()" [disabled]="soarBusy()">Close</button>
          </div>

          <ng-container *ngIf="action === 'BAN_IP' || action === 'REVOKE_SUBJECT'">
            <div class="shadcn-form-group">
              <label class="shadcn-label">Target Entity</label>
              <div class="shadcn-meta-val shadcn-mono">{{ incident()?.targetEntityType }} : {{ incident()?.targetEntityValue }}</div>
            </div>
            <div class="shadcn-form-group">
              <label for="soarDurationInput" class="shadcn-label">
                {{ action === 'BAN_IP' ? 'Ban TTL (Hours)' : 'Revocation Retention (Hours)' }}
              </label>
              <input id="soarDurationInput" type="number" min="1" max="720" class="shadcn-input" [(ngModel)]="soarDurationHours" />
            </div>
            <div class="shadcn-form-group">
              <label for="soarReasonInput" class="shadcn-label">Containment Reason</label>
              <textarea id="soarReasonInput" rows="3" class="shadcn-input" [(ngModel)]="soarReason"></textarea>
            </div>
          </ng-container>

          <ng-container *ngIf="action === 'CREATE_TICKET'">
            <div class="shadcn-form-group">
              <label for="ticketSystemSelect" class="shadcn-label">External System</label>
              <select id="ticketSystemSelect" [(ngModel)]="ticketSystem" class="shadcn-input">
                <option value="JIRA">Jira</option>
                <option value="SERVICENOW">ServiceNow</option>
                <option value="PAGERDUTY">PagerDuty</option>
                <option value="SLACK">Slack</option>
              </select>
            </div>
            <div class="shadcn-form-group">
              <label for="ticketTitleInput" class="shadcn-label">Ticket Title</label>
              <input id="ticketTitleInput" type="text" class="shadcn-input" [(ngModel)]="ticketTitle" />
            </div>
            <div class="shadcn-form-group">
              <label for="ticketAssigneeInput" class="shadcn-label">Assignee (optional)</label>
              <input id="ticketAssigneeInput" type="text" class="shadcn-input" [(ngModel)]="ticketAssignee" placeholder="e.g. soc-oncall or analyst username" />
            </div>
          </ng-container>

          <div class="shadcn-btn-row" style="justify-content: flex-end;">
            <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="closeSoarModal()" [disabled]="soarBusy()">
              Cancel
            </button>
            <button
              type="button"
              class="shadcn-btn"
              [ngClass]="action === 'CREATE_TICKET' ? 'shadcn-btn-primary' : 'shadcn-btn-destructive'"
              (click)="confirmSoarAction()"
              [disabled]="!canConfirmSoarAction() || soarBusy()"
            >
              {{ soarBusy() ? 'Executing...' : (action === 'CREATE_TICKET' ? 'Dispatch Ticket' : 'Confirm Action') }}
            </button>
          </div>
        </div>
      </div>

      <!-- Status Transition Modal -->
      <div *ngIf="showStatusModal()" class="shadcn-modal-backdrop" (click)="closeStatusModal()">
        <div class="shadcn-modal" (click)="$event.stopPropagation()" role="dialog" aria-modal="true">
          <div class="shadcn-card-header">
            <h2 class="shadcn-card-title">Transition Incident Status</h2>
            <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="closeStatusModal()">Close</button>
          </div>

          <div class="shadcn-form-group">
            <label for="targetStatusSelect" class="shadcn-label">Target Status</label>
            <select id="targetStatusSelect" [(ngModel)]="selectedTargetStatus" class="shadcn-input">
              <option value="" disabled>Select next lifecycle state...</option>
              <option *ngFor="let st of allowedTargetStatuses()" [value]="st">{{ st }}</option>
            </select>
          </div>

          <div class="shadcn-form-group">
            <label for="transitionReasonInput" class="shadcn-label">Audit Reason (5–512 characters)</label>
            <textarea
              id="transitionReasonInput"
              rows="3"
              class="shadcn-input"
              [(ngModel)]="transitionReason"
              placeholder="Document investigation findings or containment justification..."
            ></textarea>
          </div>

          <div *ngIf="modalError()" class="shadcn-alert-destructive" style="margin-bottom: 12px;">
            {{ modalError() }}
          </div>

          <div class="shadcn-btn-row" style="justify-content: flex-end;">
            <button type="button" class="shadcn-btn shadcn-btn-outline" (click)="closeStatusModal()" [disabled]="transitioning()">
              Cancel
            </button>
            <button
              type="button"
              class="shadcn-btn shadcn-btn-primary"
              (click)="submitStatusTransition()"
              [disabled]="!canSubmitTransition() || transitioning()"
            >
              {{ transitioning() ? 'Updating...' : 'Confirm Transition' }}
            </button>
          </div>
        </div>
      </div>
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
    .shadcn-back-link {
      display: inline-block;
      font-size: 0.8125rem;
      color: var(--text-secondary);
      text-decoration: none;
      margin-bottom: 4px;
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
    .shadcn-stack {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .shadcn-grid-4 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
    }
    .shadcn-grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 16px;
      align-items: start;
    }
    .shadcn-card {
      background: var(--bg-card);
      border: 1px solid var(--border-card);
      border-radius: 8px;
      padding: 18px 20px;
    }
    .shadcn-subcard {
      background: var(--bg-muted);
      border: 1px solid var(--border-subtle);
      border-radius: 6px;
      padding: 12px 14px;
      margin-top: 10px;
    }
    .shadcn-card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 10px;
    }
    .shadcn-card-title {
      margin: 0;
      font-size: 1rem;
      font-weight: 500;
      color: var(--text-primary);
    }
    .shadcn-identity-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 10px;
    }
    .shadcn-tags {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .shadcn-summary {
      margin: 0 0 14px;
      font-size: 0.9375rem;
      color: var(--text-primary);
      line-height: 1.5;
    }
    .shadcn-meta-box {
      background: var(--bg-muted);
      border: 1px solid var(--border-subtle);
      border-radius: 6px;
      padding: 10px 12px;
    }
    .shadcn-meta-label {
      font-size: 0.75rem;
      color: var(--text-secondary);
      font-weight: 500;
      margin-bottom: 4px;
    }
    .shadcn-meta-val {
      font-size: 0.8125rem;
      color: var(--text-primary);
      word-break: break-all;
    }
    .shadcn-soar-bar {
      margin-top: 16px;
      padding-top: 14px;
      border-top: 1px solid var(--border-subtle);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }
    .shadcn-subcard-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 6px;
    }
    .shadcn-subcard-text {
      margin: 0;
      font-size: 0.8125rem;
      color: var(--text-primary);
      line-height: 1.45;
    }
    .shadcn-meta-row {
      margin-top: 8px;
      display: flex;
      gap: 16px;
      flex-wrap: wrap;
      font-size: 0.75rem;
    }
    .shadcn-chip-group {
      margin-top: 10px;
    }
    .shadcn-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .shadcn-chip {
      padding: 2px 8px;
      border-radius: 6px;
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      color: var(--text-primary);
      text-decoration: none;
    }
    .shadcn-timeline {
      display: flex;
      flex-direction: column;
      gap: 8px;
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
      font-family: inherit;
    }
    .shadcn-btn-row {
      display: flex;
      gap: 8px;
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
      text-decoration: none;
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
      padding: 10px 14px;
      border-radius: 6px;
      border: 1px solid var(--accent-red-border);
      background: var(--accent-red-subtle);
      color: var(--accent-red);
      font-size: 0.875rem;
    }
    .shadcn-alert-success {
      margin-top: 10px;
      padding: 10px 14px;
      border-radius: 6px;
      border: 1px solid var(--accent-green-border);
      background: var(--accent-green-subtle);
      color: var(--accent-green);
      font-size: 0.875rem;
    }
    .shadcn-mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.75rem;
    }
    .shadcn-muted {
      color: var(--text-muted);
    }
    .shadcn-empty {
      padding: 16px 0;
      font-size: 0.8125rem;
      color: var(--text-muted);
    }
    .shadcn-soar-links {
      margin-top: 12px;
      padding-top: 10px;
      border-top: 1px solid var(--border-subtle);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .shadcn-modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.55);
      display: flex;
      align-items: center;
      justify-content: center;
      z-index: 1000;
      padding: 16px;
    }
    .shadcn-modal {
      background: var(--bg-card);
      border: 1px solid var(--border-card);
      border-radius: 8px;
      padding: 20px;
      width: 100%;
      max-width: 480px;
    }
  `]
})
export class IncidentDetailComponent implements OnInit {
  private readonly route = inject(ActivatedRoute);
  private readonly api = inject(SecurityApiService);
  readonly auth = inject(AuthService);

  readonly incidentId = signal<string>('');
  readonly loading = signal<boolean>(true);
  readonly error = signal<ProblemDetail | null>(null);

  readonly incident = signal<IncidentResponse | null>(null);
  readonly evidence = signal<EvidenceResponse[]>([]);
  readonly history = signal<IncidentStatusHistoryResponse[]>([]);
  readonly policyDecisions = signal<PolicyDecisionResponse[]>([]);

  readonly showStatusModal = signal<boolean>(false);
  readonly transitioning = signal<boolean>(false);
  readonly modalError = signal<string | null>(null);

  readonly soarBusy = signal<boolean>(false);
  readonly soarActionMessage = signal<string | null>(null);
  readonly soarActionError = signal<string | null>(null);
  readonly pendingSoarAction = signal<'BAN_IP' | 'REVOKE_SUBJECT' | 'CREATE_TICKET' | null>(null);
  readonly linkedTickets = signal<SoarTicket[]>([]);
  readonly activeBans = signal<WafBanRule[]>([]);
  readonly evaluatingPolicy = signal<boolean>(false);
  readonly adaptiveEvaluation = signal<AdaptivePolicyDecisionResponse | null>(null);

  selectedTargetStatus = '';
  transitionReason = '';
  soarReason = '';
  soarDurationHours = 24;
  ticketSystem: 'JIRA' | 'SERVICENOW' | 'PAGERDUTY' | 'SLACK' = 'JIRA';
  ticketTitle = '';
  ticketAssignee = '';

  @HostListener('document:keydown.escape')
  onEscapeKey(): void {
    if (this.pendingSoarAction()) {
      this.closeSoarModal();
    } else if (this.showStatusModal()) {
      this.closeStatusModal();
    }
  }

  ngOnInit(): void {
    this.route.paramMap.subscribe(params => {
      const id = params.get('id');
      if (id) {
        this.incidentId.set(id);
        this.loadIncidentWorkspace();
      }
    });
  }

  loadIncidentWorkspace(): void {
    const id = this.incidentId();
    if (!id) return;

    this.loading.set(true);
    this.error.set(null);

    this.api.getIncidentById(id).subscribe({
      next: (inc) => {
        this.incident.set(inc);
        this.loading.set(false);
        this.loadEvidence(id);
        this.loadHistory(id);
        this.loadPolicyDecisions(id);
        this.loadLinkedSoarState(inc);
      },
      error: (err: ProblemDetail) => {
        this.error.set(err);
        this.loading.set(false);
      }
    });
  }

  private loadEvidence(id: string): void {
    this.api.getIncidentEvidence(id).subscribe({
      next: (data) => this.evidence.set(data),
      error: (err) => console.warn('[Aegis SOC] Failed to load evidence:', err)
    });
  }

  private loadHistory(id: string): void {
    this.api.getIncidentHistory(id).subscribe({
      next: (data) => this.history.set(data),
      error: (err) => console.warn('[Aegis SOC] Failed to load status history:', err)
    });
  }

  private loadPolicyDecisions(id: string): void {
    this.api.getIncidentPolicyDecisions(id).subscribe({
      next: (data) => this.policyDecisions.set(data),
      error: (err) => console.warn('[Aegis SOC] Failed to load policy decisions:', err)
    });
  }

  private loadLinkedSoarState(inc: IncidentResponse): void {
    if (this.api.getSoarTickets) {
      this.api.getSoarTickets().subscribe({
        next: (tickets) => this.linkedTickets.set((tickets || []).filter(t => t.incidentId === inc.id)),
        error: () => this.linkedTickets.set([])
      });
    }
    if (this.api.getWafRules) {
      this.api.getWafRules().subscribe({
        next: (rules) => this.activeBans.set((rules || []).filter(r => r.incidentId === inc.id || r.ipOrCidr === inc.targetEntityValue)),
        error: () => this.activeBans.set([])
      });
    }
  }

  eventsQueryParams(): Record<string, string> {
    const inc = this.incident();
    if (!inc) return {};
    return this.isIpEntity() ? { sourceIp: inc.targetEntityValue } : { customerId: inc.targetEntityValue };
  }

  evaluatePolicy(): void {
    const id = this.incidentId();
    if (!id) return;
    this.evaluatingPolicy.set(true);
    this.soarActionError.set(null);
    this.api.evaluateIncidentPolicy(id).subscribe({
      next: (res) => {
        this.evaluatingPolicy.set(false);
        this.adaptiveEvaluation.set(res);
        this.loadPolicyDecisions(id);
      },
      error: (err: ProblemDetail) => {
        this.evaluatingPolicy.set(false);
        this.soarActionError.set(err?.detail || 'Failed to evaluate adaptive policy.');
      }
    });
  }

  refresh(): void {
    this.loadIncidentWorkspace();
  }

  isIpEntity(): boolean {
    const type = (this.incident()?.targetEntityType || '').toUpperCase();
    return type === 'IP' || type === 'SOURCE_IP' || type === 'CLIENT_IP';
  }

  isSubjectEntity(): boolean {
    const type = (this.incident()?.targetEntityType || '').toUpperCase();
    return type === 'CUSTOMER' || type === 'USER' || type === 'SUBJECT';
  }

  openSoarModal(action: 'BAN_IP' | 'REVOKE_SUBJECT' | 'CREATE_TICKET'): void {
    const inc = this.incident();
    if (!inc) return;
    this.soarActionError.set(null);
    this.soarReason = `Incident ${inc.id}: ${inc.ruleId}`;
    this.soarDurationHours = 24;
    this.ticketSystem = 'JIRA';
    this.ticketTitle = `[${inc.severity}] ${inc.ruleId} on ${inc.targetEntityValue}`;
    this.ticketAssignee = '';
    this.pendingSoarAction.set(action);
  }

  closeSoarModal(): void {
    if (!this.soarBusy()) {
      this.pendingSoarAction.set(null);
    }
  }

  canConfirmSoarAction(): boolean {
    const action = this.pendingSoarAction();
    if (!action) return false;
    if (action === 'CREATE_TICKET') {
      return this.ticketTitle.trim().length > 0;
    }
    return this.soarReason.trim().length > 0 && this.soarDurationHours >= 1;
  }

  confirmSoarAction(): void {
    const action = this.pendingSoarAction();
    if (!action || !this.canConfirmSoarAction()) return;
    if (action === 'BAN_IP') {
      this.banTargetIp();
    } else if (action === 'REVOKE_SUBJECT') {
      this.revokeTargetSubject();
    } else {
      this.dispatchSoarTicket();
    }
  }

  banTargetIp(): void {
    const inc = this.incident();
    if (!inc) return;
    this.soarBusy.set(true);
    this.soarActionMessage.set(null);
    this.soarActionError.set(null);

    this.api.addWafBan({
      ipOrCidr: inc.targetEntityValue,
      reason: this.soarReason.trim() || `Incident ${inc.id}: ${inc.ruleId}`,
      incidentId: inc.id,
      ttlHours: this.soarDurationHours || 24
    }).subscribe({
      next: (rule) => {
        this.soarBusy.set(false);
        this.pendingSoarAction.set(null);
        this.soarActionMessage.set(`Dynamic WAF ban ${rule.id} applied for ${rule.ipOrCidr}.`);
        this.loadLinkedSoarState(inc);
      },
      error: (err: ProblemDetail) => {
        this.soarBusy.set(false);
        this.pendingSoarAction.set(null);
        this.soarActionError.set(err?.detail || 'Failed to apply WAF IP ban.');
      }
    });
  }

  revokeTargetSubject(): void {
    const inc = this.incident();
    if (!inc) return;
    this.soarBusy.set(true);
    this.soarActionMessage.set(null);
    this.soarActionError.set(null);

    this.api.revokeSubject({
      subject: inc.targetEntityValue,
      reason: this.soarReason.trim() || `Incident ${inc.id}: ${inc.ruleId}`,
      retentionHours: this.soarDurationHours || 24
    }).subscribe({
      next: () => {
        this.soarBusy.set(false);
        this.pendingSoarAction.set(null);
        this.soarActionMessage.set(`All active tokens revoked for subject ${inc.targetEntityValue}.`);
      },
      error: (err: ProblemDetail) => {
        this.soarBusy.set(false);
        this.pendingSoarAction.set(null);
        this.soarActionError.set(err?.detail || 'Failed to revoke subject tokens.');
      }
    });
  }

  dispatchSoarTicket(): void {
    const inc = this.incident();
    if (!inc) return;
    this.soarBusy.set(true);
    this.soarActionMessage.set(null);
    this.soarActionError.set(null);

    const assignee = this.ticketAssignee.trim();
    this.api.createSoarTicket({
      incidentId: inc.id,
      externalSystem: this.ticketSystem,
      title: this.ticketTitle.trim() || `[${inc.severity}] ${inc.ruleId} on ${inc.targetEntityValue}`,
      severity: inc.severity,
      ...(assignee ? { assignee } : {})
    }).subscribe({
      next: (ticket) => {
        this.soarBusy.set(false);
        this.pendingSoarAction.set(null);
        this.soarActionMessage.set(`Dispatched SOAR ticket ${ticket.externalTicketId} (${ticket.status}).`);
        this.loadLinkedSoarState(inc);
      },
      error: (err: ProblemDetail) => {
        this.soarBusy.set(false);
        this.pendingSoarAction.set(null);
        this.soarActionError.set(err?.detail || 'Failed to create SOAR ticket.');
      }
    });
  }

  readonly allowedTargetStatuses = computed(() => {
    const current = this.incident()?.status;
    if (!current) return [];

    switch (current) {
      case 'OPEN':
        return ['INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
      case 'INVESTIGATING':
        return ['CONTAINED', 'RESOLVED', 'FALSE_POSITIVE'];
      case 'CONTAINED':
        return ['INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
      case 'RESOLVED':
      case 'FALSE_POSITIVE':
        return ['INVESTIGATING'];
      default:
        return [];
    }
  });

  isTerminalStatus(): boolean {
    const s = this.incident()?.status;
    return s === 'RESOLVED' || s === 'FALSE_POSITIVE';
  }

  openStatusModal(): void {
    this.selectedTargetStatus = '';
    this.transitionReason = '';
    this.modalError.set(null);
    this.showStatusModal.set(true);
  }

  closeStatusModal(): void {
    if (!this.transitioning()) {
      this.showStatusModal.set(false);
    }
  }

  canSubmitTransition(): boolean {
    if (!this.selectedTargetStatus) return false;
    const len = this.transitionReason.trim().length;
    if (len < 5 || len > 512) return false;

    if (this.isTerminalStatus() && !this.auth.isSecurityAdmin()) {
      return false;
    }

    return true;
  }

  submitStatusTransition(): void {
    if (!this.canSubmitTransition()) return;

    this.transitioning.set(true);
    this.modalError.set(null);

    const id = this.incidentId();
    this.api.updateIncidentStatus(id, {
      targetStatus: this.selectedTargetStatus as IncidentStatus,
      reason: this.transitionReason.trim()
    }).subscribe({
      next: (updatedInc) => {
        this.incident.set(updatedInc);
        this.transitioning.set(false);
        this.showStatusModal.set(false);
        this.loadHistory(id);
      },
      error: (err: ProblemDetail) => {
        this.transitioning.set(false);
        if (err.status === 409) {
          this.modalError.set(`Conflict: ${err.detail || 'Invalid status transition for this incident state.'}`);
        } else if (err.status === 403) {
          this.modalError.set(`Forbidden: Reopening terminal incidents requires SECURITY_ADMIN role.`);
        } else {
          this.modalError.set(err.detail || 'Failed to update incident status.');
        }
      }
    });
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
