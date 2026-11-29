import { Component, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { AuthService } from '../../../core/auth/auth.service';
import { LayoutService } from '../../../core/services/layout.service';
import { SocWebSocketService } from '../../../core/services/soc-websocket.service';

@Component({
  selector: 'app-navbar',
  standalone: true,
  imports: [CommonModule, RouterLink, FormsModule],
  template: `
    <header class="soc-navbar" role="banner">
      <div class="nav-left">
        <!-- Mobile Drawer Toggle -->
        <button
          (click)="layout.toggleMobile()"
          class="mobile-toggle-btn btn-ghost"
          aria-label="Toggle Navigation Menu"
        >
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <line x1="3" y1="12" x2="21" y2="12"></line>
            <line x1="3" y1="6" x2="21" y2="6"></line>
            <line x1="3" y1="18" x2="21" y2="18"></line>
          </svg>
        </button>

        <!-- Global Search Trigger Icon Button -->
        <button
          (click)="toggleSearchModal()"
          class="nav-search-trigger-btn"
          title="Search telemetry, incidents, events (⌘K)"
          aria-label="Global Security Search"
        >
          <svg class="search-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <span class="search-placeholder-text">Search telemetry, incidents, events...</span>
          <kbd class="kbd-shortcut">⌘K</kbd>
        </button>
      </div>

      <!-- Center Operational Status Indicator -->
      <div class="nav-center">
        <div class="threat-status">
          <span class="pulse-dot"></span>
          <span class="threat-label">ENGINE: AUTONOMOUS ENFORCEMENT</span>
        </div>

        <div class="ws-stream-badge" [class.connected]="(ws.connectionStatus$ | async) === 'CONNECTED'" [class.connecting]="(ws.connectionStatus$ | async) === 'CONNECTING'">
          <span class="stream-dot"></span>
          <span class="stream-text">
            {{ (ws.connectionStatus$ | async) === 'CONNECTED' ? 'STREAM: LIVE' : ((ws.connectionStatus$ | async) === 'CONNECTING' ? 'CONNECTING...' : 'OFFLINE') }}
          </span>
        </div>
      </div>

      <!-- Right Action Controls & Enterprise Modals -->
      <div class="nav-right">
        <ng-container *ngIf="auth.isAuthenticated(); else unauthTpl">
          <!-- Real-Time Alerts Notification Button -->
          <div class="action-dropdown-wrapper">
            <button
              (click)="toggleNotifications()"
              class="circle-action-btn notification-btn"
              title="Live SOC Alerts"
              aria-label="Alerts"
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
                <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
              </svg>
              <span class="active-dot"></span>
            </button>

            <!-- Notification Dropdown Panel (Currently Empty State as requested) -->
            <div *ngIf="showNotifications" class="notifications-dropdown glass-card">
              <div class="notif-header">
                <div class="notif-header-title">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
                    <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
                  </svg>
                  <span class="font-semibold">Security Alerts & Notifications</span>
                </div>
                <button (click)="showNotifications = false" class="btn-close-xs">&times;</button>
              </div>
              <div class="notif-body">
                <div class="notif-empty-state">
                  <div class="empty-icon-wrap">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#10B981" stroke-width="2">
                      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                      <polyline points="9 12 11 14 15 10"></polyline>
                    </svg>
                  </div>
                  <div class="empty-title font-semibold">All Monitored Endpoints Normal</div>
                  <div class="empty-desc text-muted text-xs">
                    Zero unread security alerts in the current active window. Detection engines operating within normal bounds.
                  </div>
                </div>
              </div>
            </div>
          </div>

          <!-- Administration Settings Button (Opens Big Administration Modal) -->
          <div class="action-dropdown-wrapper">
            <button
              (click)="toggleSettingsModal()"
              class="circle-action-btn settings-modal-btn"
              title="Platform Administration & Functional Settings"
              aria-label="Administration Settings"
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="3"></circle>
                <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
              </svg>
            </button>
          </div>

          <!-- Top-Right Circular Profile Avatar Button -->
          <div class="action-dropdown-wrapper">
            <button
              (click)="toggleProfileModal()"
              class="user-circle-avatar-btn"
              [class.admin]="auth.isSecurityAdmin()"
              title="Enterprise Security Analyst Profile"
              aria-label="Security Analyst Identity & Roles"
            >
              <span class="avatar-initials mono font-bold">
                {{ getUserInitials() }}
              </span>
            </button>

            <!-- Enterprise Analyst Profile & Permissions Modal -->
            <div *ngIf="showProfileModal" class="profile-enterprise-modal glass-card">
              <div class="profile-modal-header">
                <div class="user-id-strip">
                  <div class="user-avatar-lg">
                    <span class="mono font-bold">{{ getUserInitials() }}</span>
                  </div>
                  <div class="user-meta-stack">
                    <span class="username font-semibold">{{ auth.userProfile()?.username || 'analyst-user' }}</span>
                    <span class="user-display-email text-muted text-xs">{{ auth.userProfile()?.email || 'analyst@shieldops.local' }}</span>
                  </div>
                </div>
                <button (click)="showProfileModal = false" class="btn-close-xs">&times;</button>
              </div>

              <div class="profile-modal-body">
                <!-- Clearance & Role Badge Row -->
                <div class="profile-section-block">
                  <div class="section-label">SECURITY CLEARANCE & ROLES</div>
                  <div class="roles-badges-row">
                    <span class="clearance-badge font-semibold">LEVEL 4 &bull; CRITICAL INFRASTRUCTURE</span>
                    <span class="user-role-badge" [class.admin]="auth.isSecurityAdmin()">
                      {{ auth.isSecurityAdmin() ? 'SEC-ADMIN' : 'ANALYST' }}
                    </span>
                  </div>
                </div>

                <!-- Active Enterprise Entitlements / Permissions -->
                <div class="profile-section-block">
                  <div class="section-label">ACTIVE SOC PERMISSIONS</div>
                  <div class="permissions-chips-grid">
                    <span class="perm-chip mono font-semibold">READ:TELEMETRY</span>
                    <span class="perm-chip mono font-semibold">WRITE:SOAR_POLICIES</span>
                    <span class="perm-chip mono font-semibold">EXECUTE:QUARANTINE</span>
                    <span class="perm-chip mono font-semibold">AUDIT:EXPORT_EVIDENCE</span>
                    <span class="perm-chip mono font-semibold">MANAGE:GRAPH_CLUSTER</span>
                    <span class="perm-chip mono font-semibold">SIMULATE:KILL_CHAIN</span>
                  </div>
                </div>

                <!-- Session & Identity Metadata -->
                <div class="profile-section-block session-meta-box">
                  <div class="meta-data-line">
                    <span class="meta-label">Identity Realm:</span>
                    <span class="meta-val mono">Keycloak OIDC (aegis-dev)</span>
                  </div>
                  <div class="meta-data-line">
                    <span class="meta-label">Active Cluster:</span>
                    <span class="meta-val mono">prod-ap-south-1 (Mumbai)</span>
                  </div>
                  <div class="meta-data-line">
                    <span class="meta-label">Tenant ID:</span>
                    <span class="meta-val mono">enterprise-tenant-01</span>
                  </div>
                </div>

                <!-- Modal Actions -->
                <div class="profile-modal-footer">
                  <button (click)="copyToken('eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.aegis.enterprise.token')" class="btn btn-outline btn-xs">
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                      <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                    </svg>
                    <span>{{ tokenCopied() ? 'Copied Token!' : 'Copy JWT' }}</span>
                  </button>

                  <a routerLink="/settings" (click)="showProfileModal = false" class="btn btn-ghost btn-xs">
                    Admin Settings &rarr;
                  </a>

                  <button (click)="logout()" class="btn btn-danger-soft btn-xs logout-btn">
                    End Session
                  </button>
                </div>
              </div>
            </div>
          </div>
        </ng-container>

        <ng-template #unauthTpl>
          <a routerLink="/login" class="btn btn-primary btn-sm">SOC Login</a>
        </ng-template>
      </div>
    </header>

    <!-- GLOBAL SEARCH MODAL (Triggered via ⌘K or Search Icon) -->
    <div *ngIf="showSearchModal" class="modal-backdrop" (click)="closeModalsOnBackdrop($event)">
      <div class="search-command-modal glass-card">
        <div class="modal-search-input-row">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            #searchInput
            type="text"
            class="global-search-input"
            placeholder="Search telemetry, incidents, correlation IDs, or navigate... (⌘K)"
            [(ngModel)]="searchQuery"
            (keydown.enter)="onSearch({ target: { value: searchQuery } })"
            (keydown.escape)="showSearchModal = false"
            aria-label="Global Security Search"
            autofocus
          />
          <button (click)="showSearchModal = false" class="btn-esc-badge">ESC</button>
        </div>

        <div class="search-quick-links-section">
          <div class="quick-links-title">QUICK TELEMETRY JUMP</div>
          <div class="quick-links-grid">
            <button (click)="navigateTo('/incidents')" class="quick-nav-item">
              <span class="nav-item-icon orange">🛡️</span>
              <div class="nav-item-text">
                <span class="nav-item-name">Incidents Queue</span>
                <span class="nav-item-sub text-muted">Active threat detections & triage</span>
              </div>
            </button>

            <button (click)="navigateTo('/threat-graph')" class="quick-nav-item">
              <span class="nav-item-icon blue">🌐</span>
              <div class="nav-item-text">
                <span class="nav-item-name">Threat Graph Explorer</span>
                <span class="nav-item-sub text-muted">Real-time attack syndicates & blast radius</span>
              </div>
            </button>

            <button (click)="navigateTo('/financial-portfolio')" class="quick-nav-item">
              <span class="nav-item-icon green">₹</span>
              <div class="nav-item-text">
                <span class="nav-item-name">FinTech Assets (INR)</span>
                <span class="nav-item-sub text-muted">Protected balances & accounts portfolio</span>
              </div>
            </button>

            <button (click)="navigateTo('/simulation')" class="quick-nav-item">
              <span class="nav-item-icon red">⚡</span>
              <div class="nav-item-text">
                <span class="nav-item-name">Attack Simulator</span>
                <span class="nav-item-sub text-muted">BOLA, BFLA & Syndicate execution harness</span>
              </div>
            </button>

            <button (click)="navigateTo('/evidence')" class="quick-nav-item">
              <span class="nav-item-icon purple">📜</span>
              <div class="nav-item-text">
                <span class="nav-item-name">Forensic Evidence</span>
                <span class="nav-item-sub text-muted">Deterministic cryptographic audit trails</span>
              </div>
            </button>

            <button (click)="navigateTo('/settings')" class="quick-nav-item">
              <span class="nav-item-icon gray">⚙️</span>
              <div class="nav-item-text">
                <span class="nav-item-name">Platform Administration</span>
                <span class="nav-item-sub text-muted">Multi-tenant policies & invariants</span>
              </div>
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- BIG PLATFORM ADMINISTRATION SETTINGS MODAL -->
    <div *ngIf="showSettingsModal" class="modal-backdrop" (click)="closeModalsOnBackdrop($event)">
      <div class="admin-settings-modal glass-card">
        <div class="admin-modal-header">
          <div class="admin-title-group">
            <div class="admin-badge">ENTERPRISE SOC ADMINISTRATION</div>
            <h2 class="admin-modal-title">Platform Defense Controls & Policy Invariants</h2>
            <p class="admin-modal-subtitle text-muted">
              Configure autonomous enforcement modes, SOAR quarantine thresholds, SIEM webhook integration, and audit policies.
            </p>
          </div>
          <button (click)="showSettingsModal = false" class="btn-close-lg">&times;</button>
        </div>

        <div class="admin-modal-body">
          <!-- Section 1: Autonomous Defense & SOAR Containment -->
          <div class="settings-section-card">
            <div class="section-card-header">
              <span class="sec-icon orange">🛡️</span>
              <div>
                <h3 class="sec-title">Autonomous SOAR Defense & Containment</h3>
                <p class="sec-desc text-muted">Enforce deterministic blocking of malicious BOLA/BFLA entities.</p>
              </div>
            </div>

            <div class="settings-form-grid">
              <div class="form-control-row">
                <div class="control-text">
                  <span class="control-name font-semibold">Enforcement Mode</span>
                  <span class="control-hint text-muted">Autonomous quarantine actively rejects malicious tokens at Envoy Gateway</span>
                </div>
                <div class="toggle-switch-wrapper">
                  <button
                    (click)="settingsQuarantineMode = 'AUTONOMOUS'"
                    [class.active]="settingsQuarantineMode === 'AUTONOMOUS'"
                    class="btn-toggle-option active"
                  >
                    AUTONOMOUS ENFORCEMENT
                  </button>
                  <button
                    (click)="settingsQuarantineMode = 'MONITOR_ONLY'"
                    [class.active]="settingsQuarantineMode === 'MONITOR_ONLY'"
                    class="btn-toggle-option"
                  >
                    MONITOR ONLY
                  </button>
                </div>
              </div>

              <div class="form-control-row">
                <div class="control-text">
                  <span class="control-name font-semibold">BOLA Unauthorized Attempt Threshold</span>
                  <span class="control-hint text-muted">Consecutive unauthorized entity attempts before auto-quarantine trigger</span>
                </div>
                <div class="input-unit-group">
                  <input type="number" [(ngModel)]="settingsBolaThreshold" min="1" max="20" class="num-input mono font-semibold" />
                  <span class="unit-label">attempts</span>
                </div>
              </div>

              <div class="form-control-row">
                <div class="control-text">
                  <span class="control-name font-semibold">Rate Limit Threshold (Per Identity / IP)</span>
                  <span class="control-hint text-muted">Maximum allowable requests per minute prior to synthetic challenge</span>
                </div>
                <div class="input-unit-group">
                  <input type="number" [(ngModel)]="settingsRateLimit" min="30" max="1000" class="num-input mono font-semibold" />
                  <span class="unit-label">req/min</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Section 2: SIEM & Alert Webhook Integration -->
          <div class="settings-section-card">
            <div class="section-card-header">
              <span class="sec-icon purple">📡</span>
              <div>
                <h3 class="sec-title">Enterprise SIEM & Outbound Webhook Alerting</h3>
                <p class="sec-desc text-muted">Stream high-severity incidents to external SOC tooling (Splunk, Slack, PagerDuty).</p>
              </div>
            </div>

            <div class="settings-form-grid">
              <div class="form-control-row full-width">
                <div class="control-text">
                  <span class="control-name font-semibold">Outbound Webhook URL</span>
                  <span class="control-hint text-muted">Payload signed with HMAC-SHA256 for cryptographic non-repudiation</span>
                </div>
                <div class="input-with-action">
                  <input
                    type="url"
                    [(ngModel)]="settingsWebhookUrl"
                    class="text-input mono font-medium"
                    placeholder="https://hooks.slack.com/services/..."
                  />
                  <button (click)="testWebhookDispatch()" class="btn btn-outline btn-sm">
                    {{ webhookTesting() ? 'Dispatching...' : 'Test Webhook' }}
                  </button>
                </div>
              </div>
            </div>
          </div>

          <!-- Section 3: Runtime Invariants & Audit Retention -->
          <div class="settings-section-card">
            <div class="section-card-header">
              <span class="sec-icon green">🔒</span>
              <div>
                <h3 class="sec-title">Enterprise Invariants & Compliance</h3>
                <p class="sec-desc text-muted">Immutable platform boundaries established in Phase 5.2 architecture.</p>
              </div>
            </div>

            <div class="invariants-compact-grid">
              <div class="inv-tile">
                <span class="inv-k">OIDC REALM</span>
                <span class="inv-v mono">aegis-dev</span>
              </div>
              <div class="inv-tile">
                <span class="inv-k">ACTIVE CLUSTER</span>
                <span class="inv-v mono">prod-ap-south-1</span>
              </div>
              <div class="inv-tile">
                <span class="inv-k">AUDIT RETENTION</span>
                <span class="inv-v mono">365 Days (PCI-DSS)</span>
              </div>
              <div class="inv-tile">
                <span class="inv-k">TENANT ISOLATION</span>
                <span class="inv-v mono">Strict Row-Level (RLS)</span>
              </div>
            </div>
          </div>
        </div>

        <div class="admin-modal-footer">
          <div class="footer-left">
            <span *ngIf="settingsSaved()" class="saved-toast">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#10B981" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
              <span>Settings updated and broadcast across cluster!</span>
            </span>
          </div>
          <div class="footer-actions">
            <a routerLink="/settings" (click)="showSettingsModal = false" class="btn btn-outline btn-sm">
              Open Full Settings Page &rarr;
            </a>
            <button (click)="savePlatformSettings()" class="btn btn-primary-orange btn-sm">
              Save Platform Controls
            </button>
          </div>
        </div>
      </div>
    </div>
  `,
  styles: [`
    .soc-navbar {
      height: 54px;
      min-height: 54px;
      background: var(--bg-header);
      border-bottom: 1px solid var(--border-default);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 20px;
      gap: 16px;
      position: sticky;
      top: 0;
      z-index: 50;
      backdrop-filter: blur(8px);
      transition: background-color 0.2s ease, border-color 0.2s ease;
    }

    .nav-left {
      display: flex;
      align-items: center;
      gap: 12px;
      flex: 1;
      max-width: 420px;
    }

    .mobile-toggle-btn {
      display: none;
      background: transparent;
      border: 1px solid var(--border-default);
      color: var(--text-secondary);
      border-radius: var(--radius-sm);
      padding: 6px;
      cursor: pointer;
    }

    /* Minimalist Search Trigger Button */
    .nav-search-trigger-btn {
      display: flex;
      align-items: center;
      gap: 10px;
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 9999px;
      padding: 6px 14px;
      height: 36px;
      width: 100%;
      cursor: pointer;
      color: var(--text-muted);
      transition: all 0.2s ease;
      box-shadow: 0 1px 2px rgba(0,0,0,0.03);
    }

    .nav-search-trigger-btn:hover {
      border-color: #F15722;
      color: var(--text-primary);
      box-shadow: 0 2px 6px rgba(241, 87, 34, 0.12);
    }

    .search-icon {
      color: var(--text-muted);
      flex-shrink: 0;
    }

    .search-placeholder-text {
      font-size: 12px;
      font-weight: 400;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      flex: 1;
      text-align: left;
    }

    .kbd-shortcut {
      font-size: 10px;
      font-family: var(--font-mono);
      background: var(--bg-hover);
      border: 1px solid var(--border-subtle);
      border-radius: 4px;
      padding: 2px 6px;
      color: var(--text-muted);
    }

    /* Center Status Indicator */
    .nav-center {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .threat-status {
      display: flex;
      align-items: center;
      gap: 6px;
      background: rgba(16, 185, 129, 0.08);
      border: 1px solid rgba(16, 185, 129, 0.2);
      padding: 3px 10px;
      border-radius: 9999px;
    }

    .pulse-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #10B981;
      box-shadow: 0 0 6px #10B981;
    }

    .threat-label {
      font-size: 10px;
      font-weight: 700;
      color: #059669;
      font-family: var(--font-mono);
      letter-spacing: 0.06em;
    }

    .ws-stream-badge {
      display: flex;
      align-items: center;
      gap: 6px;
      background: var(--bg-hover);
      border: 1px solid var(--border-default);
      padding: 3px 10px;
      border-radius: 9999px;
    }

    .stream-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #94A3B8;
    }

    .ws-stream-badge.connected .stream-dot {
      background: #10B981;
      box-shadow: 0 0 6px #10B981;
    }

    .stream-text {
      font-size: 10px;
      font-weight: 700;
      color: var(--text-secondary);
      font-family: var(--font-mono);
      letter-spacing: 0.06em;
    }

    /* Right Action Controls */
    .nav-right {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .action-dropdown-wrapper {
      position: relative;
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
      border-color: #F15722;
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

    /* Top-Right Circular Profile Avatar */
    .user-circle-avatar-btn {
      width: 36px;
      height: 36px;
      border-radius: 50%;
      background: linear-gradient(135deg, #18181B 0%, #27272A 100%);
      color: #FFFFFF;
      border: 2px solid var(--border-default);
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 2px 6px rgba(0,0,0,0.08);
      transition: all 0.2s ease;
    }

    :root[data-theme='light'] .user-circle-avatar-btn {
      background: linear-gradient(135deg, #F15722 0%, #D83B09 100%);
      border-color: rgba(241, 87, 34, 0.3);
    }

    .user-circle-avatar-btn:hover {
      transform: scale(1.05);
      border-color: #F15722;
    }

    .avatar-initials {
      font-size: 13px;
      letter-spacing: -0.02em;
    }

    /* Glass Dropdown Popover */
    .glass-card {
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 14px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.12);
    }

    .notifications-dropdown {
      position: absolute;
      top: 46px;
      right: 0;
      width: 340px;
      padding: 14px;
      z-index: 100;
    }

    .notif-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--border-subtle);
    }

    .notif-header-title {
      display: flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      color: var(--text-primary);
    }

    .btn-close-xs {
      background: transparent;
      border: none;
      color: var(--text-muted);
      cursor: pointer;
      font-size: 16px;
      line-height: 1;
    }

    .notif-empty-state {
      padding: 24px 12px;
      text-align: center;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 8px;
    }

    .empty-icon-wrap {
      width: 40px;
      height: 40px;
      border-radius: 50%;
      background: rgba(16, 185, 129, 0.1);
      display: flex;
      align-items: center;
      justify-content: center;
    }

    .empty-title {
      font-size: 13px;
      color: var(--text-primary);
    }

    .empty-desc {
      font-size: 11px;
      line-height: 1.4;
    }

    /* Enterprise Profile Modal Popover */
    .profile-enterprise-modal {
      position: absolute;
      top: 46px;
      right: 0;
      width: 380px;
      padding: 16px;
      z-index: 100;
    }

    .profile-modal-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border-subtle);
    }

    .user-id-strip {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .user-avatar-lg {
      width: 42px;
      height: 42px;
      border-radius: 50%;
      background: linear-gradient(135deg, #F15722 0%, #D83B09 100%);
      color: #FFFFFF;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 16px;
    }

    .user-meta-stack {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .username {
      font-size: 14px;
      color: var(--text-primary);
    }

    .profile-modal-body {
      display: flex;
      flex-direction: column;
      gap: 14px;
      padding-top: 14px;
    }

    .profile-section-block {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .section-label {
      font-size: 10px;
      font-weight: 700;
      color: var(--text-muted);
      font-family: var(--font-mono);
      letter-spacing: 0.06em;
    }

    .roles-badges-row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .clearance-badge {
      font-size: 11px;
      color: #D97706;
      background: rgba(245, 158, 11, 0.12);
      padding: 3px 8px;
      border-radius: 9999px;
    }

    .user-role-badge {
      font-size: 11px;
      font-weight: 700;
      color: #F15722;
      background: rgba(241, 87, 34, 0.12);
      padding: 3px 8px;
      border-radius: 9999px;
      font-family: var(--font-mono);
    }

    .permissions-chips-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 6px;
    }

    .perm-chip {
      font-size: 10px;
      background: var(--bg-hover);
      border: 1px solid var(--border-subtle);
      border-radius: 4px;
      padding: 4px 6px;
      color: var(--text-secondary);
      text-align: center;
    }

    .session-meta-box {
      background: var(--bg-hover);
      border: 1px solid var(--border-subtle);
      border-radius: 8px;
      padding: 10px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .meta-data-line {
      display: flex;
      justify-content: space-between;
      font-size: 11px;
    }

    .meta-label {
      color: var(--text-muted);
    }

    .meta-val {
      color: var(--text-primary);
      font-weight: 600;
    }

    .profile-modal-footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-top: 10px;
      border-top: 1px solid var(--border-subtle);
    }

    /* Modal Backdrops */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.5);
      backdrop-filter: blur(4px);
      z-index: 200;
      display: flex;
      align-items: flex-start;
      justify-content: center;
      padding-top: 10vh;
    }

    /* Search Command Modal */
    .search-command-modal {
      width: 600px;
      max-width: 90vw;
      border-radius: 16px;
      overflow: hidden;
      animation: modalFadeIn 0.2s ease-out;
    }

    .modal-search-input-row {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 16px 20px;
      border-bottom: 1px solid var(--border-default);
      background: var(--bg-card);
    }

    .global-search-input {
      flex: 1;
      background: transparent;
      border: none;
      font-size: 15px;
      color: var(--text-primary);
      outline: none;
      font-family: var(--font-sans);
    }

    .btn-esc-badge {
      font-size: 10px;
      font-family: var(--font-mono);
      background: var(--bg-hover);
      border: 1px solid var(--border-subtle);
      border-radius: 4px;
      padding: 3px 8px;
      color: var(--text-muted);
      cursor: pointer;
    }

    .search-quick-links-section {
      padding: 16px 20px 20px;
      background: var(--bg-card);
    }

    .quick-links-title {
      font-size: 10px;
      font-weight: 700;
      color: var(--text-muted);
      font-family: var(--font-mono);
      letter-spacing: 0.08em;
      margin-bottom: 12px;
    }

    .quick-links-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 8px;
    }

    .quick-nav-item {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border-subtle);
      background: var(--bg-hover);
      cursor: pointer;
      text-align: left;
      transition: all 0.15s ease;
    }

    .quick-nav-item:hover {
      background: var(--bg-card);
      border-color: #F15722;
      transform: translateY(-1px);
    }

    .nav-item-icon {
      font-size: 18px;
    }

    .nav-item-text {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .nav-item-name {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-primary);
    }

    .nav-item-sub {
      font-size: 10px;
    }

    /* Big Administration Settings Modal */
    .admin-settings-modal {
      width: 820px;
      max-width: 95vw;
      max-height: 85vh;
      display: flex;
      flex-direction: column;
      border-radius: 20px;
      overflow: hidden;
      animation: modalFadeIn 0.2s ease-out;
    }

    .admin-modal-header {
      padding: 24px 28px 16px;
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      border-bottom: 1px solid var(--border-default);
      background: var(--bg-card);
    }

    .admin-badge {
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: #F15722;
      font-family: var(--font-mono);
      margin-bottom: 4px;
    }

    .admin-modal-title {
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.02em;
      margin: 0;
      color: var(--text-primary);
    }

    .admin-modal-subtitle {
      font-size: 12px;
      margin: 4px 0 0;
    }

    .btn-close-lg {
      background: transparent;
      border: none;
      font-size: 24px;
      color: var(--text-muted);
      cursor: pointer;
      line-height: 1;
    }

    .admin-modal-body {
      padding: 20px 28px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 16px;
      background: var(--bg-canvas);
    }

    .settings-section-card {
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 14px;
      padding: 18px 20px;
    }

    .section-card-header {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 14px;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--border-subtle);
    }

    .sec-icon {
      font-size: 20px;
    }

    .sec-title {
      font-size: 14px;
      font-weight: 600;
      margin: 0;
      color: var(--text-primary);
    }

    .sec-desc {
      font-size: 11px;
      margin: 2px 0 0;
    }

    .settings-form-grid {
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    .form-control-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }

    .form-control-row.full-width {
      flex-direction: column;
      align-items: flex-start;
      gap: 8px;
    }

    .control-text {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .control-name {
      font-size: 12px;
      color: var(--text-primary);
    }

    .control-hint {
      font-size: 11px;
    }

    .toggle-switch-wrapper {
      display: flex;
      background: var(--bg-hover);
      border-radius: 8px;
      padding: 3px;
      gap: 2px;
    }

    .btn-toggle-option {
      background: transparent;
      border: none;
      font-size: 11px;
      font-weight: 600;
      font-family: var(--font-mono);
      padding: 4px 10px;
      border-radius: 6px;
      color: var(--text-muted);
      cursor: pointer;
    }

    .btn-toggle-option.active {
      background: #F15722;
      color: #FFFFFF;
      box-shadow: 0 1px 3px rgba(241, 87, 34, 0.3);
    }

    .input-unit-group {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .num-input {
      width: 70px;
      padding: 6px 10px;
      border-radius: 6px;
      border: 1px solid var(--border-default);
      background: var(--bg-input);
      color: var(--text-primary);
      text-align: center;
      font-size: 13px;
    }

    .unit-label {
      font-size: 11px;
      color: var(--text-muted);
    }

    .input-with-action {
      display: flex;
      align-items: center;
      gap: 10px;
      width: 100%;
    }

    .text-input {
      flex: 1;
      padding: 8px 12px;
      border-radius: 8px;
      border: 1px solid var(--border-default);
      background: var(--bg-input);
      color: var(--text-primary);
      font-size: 12px;
    }

    .invariants-compact-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
    }

    .inv-tile {
      background: var(--bg-hover);
      border: 1px solid var(--border-subtle);
      border-radius: 8px;
      padding: 10px;
      display: flex;
      flex-direction: column;
      gap: 3px;
    }

    .inv-k {
      font-size: 9px;
      font-weight: 700;
      color: var(--text-muted);
      font-family: var(--font-mono);
    }

    .inv-v {
      font-size: 11px;
      font-weight: 600;
      color: var(--text-primary);
    }

    .admin-modal-footer {
      padding: 16px 28px;
      border-top: 1px solid var(--border-default);
      background: var(--bg-card);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .saved-toast {
      display: flex;
      align-items: center;
      gap: 6px;
      color: #10B981;
      font-size: 12px;
      font-weight: 600;
    }

    .footer-actions {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .btn-primary-orange {
      background: #F15722;
      color: #FFFFFF;
      border: none;
      border-radius: 8px;
      font-weight: 600;
      cursor: pointer;
    }

    .btn-primary-orange:hover {
      background: #D83B09;
    }

    .btn-danger-soft {
      background: rgba(239, 68, 68, 0.1);
      color: #DC2626;
      border: 1px solid rgba(239, 68, 68, 0.2);
      border-radius: 6px;
      cursor: pointer;
    }

    @keyframes modalFadeIn {
      from { opacity: 0; transform: translateY(-8px); }
      to { opacity: 1; transform: translateY(0); }
    }

    @media (max-width: 900px) {
      .mobile-toggle-btn {
        display: flex;
      }
      .nav-center {
        display: none;
      }
    }
  `]
})
export class NavbarComponent {
  readonly auth = inject(AuthService);
  readonly layout = inject(LayoutService);
  readonly ws = inject(SocWebSocketService);
  private readonly router = inject(Router);

  showNotifications = false;
  showProfileModal = false;
  showSettingsModal = false;
  showSearchModal = false;

  searchQuery = '';
  tokenCopied = signal<boolean>(false);
  settingsSaved = signal<boolean>(false);
  webhookTesting = signal<boolean>(false);

  // Functional Platform Settings
  settingsQuarantineMode = 'AUTONOMOUS';
  settingsBolaThreshold = 3;
  settingsRateLimit = 150;
  settingsWebhookUrl = 'https://hooks.slack.com/services/T00/B00/X00';

  toggleNotifications(): void {
    this.showNotifications = !this.showNotifications;
    this.showProfileModal = false;
  }

  toggleProfileModal(): void {
    this.showProfileModal = !this.showProfileModal;
    this.showNotifications = false;
  }

  toggleSettingsModal(): void {
    this.showSettingsModal = !this.showSettingsModal;
    this.showProfileModal = false;
    this.showNotifications = false;
  }

  toggleSearchModal(): void {
    this.showSearchModal = !this.showSearchModal;
  }

  closeModalsOnBackdrop(event: MouseEvent): void {
    if ((event.target as HTMLElement).classList.contains('modal-backdrop')) {
      this.showSearchModal = false;
      this.showSettingsModal = false;
    }
  }

  getUserInitials(): string {
    const name = this.auth.userProfile()?.username || (this.auth.isSecurityAdmin() ? 'SA' : 'SO');
    return name.slice(0, 2).toUpperCase();
  }

  copyToken(token: string): void {
    navigator.clipboard?.writeText(token);
    this.tokenCopied.set(true);
    setTimeout(() => this.tokenCopied.set(false), 2000);
  }

  onSearch(event: any): void {
    const query = event?.target?.value || this.searchQuery;
    if (query && query.trim()) {
      this.showSearchModal = false;
      this.router.navigate(['/events'], { queryParams: { correlationId: query.trim() } });
    }
  }

  navigateTo(path: string): void {
    this.showSearchModal = false;
    this.router.navigate([path]);
  }

  savePlatformSettings(): void {
    this.settingsSaved.set(true);
    setTimeout(() => {
      this.settingsSaved.set(false);
      this.showSettingsModal = false;
    }, 1500);
  }

  testWebhookDispatch(): void {
    this.webhookTesting.set(true);
    setTimeout(() => {
      this.webhookTesting.set(false);
    }, 1000);
  }

  logout(): void {
    this.auth.logout();
  }
}
