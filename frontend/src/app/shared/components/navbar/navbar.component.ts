import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink, Router } from '@angular/router';
import { AuthService } from '../../../core/auth/auth.service';
import { LayoutService } from '../../../core/services/layout.service';
import { SocWebSocketService } from '../../../core/services/soc-websocket.service';
import { ThemeService } from '../../../core/theme/theme.service';

@Component({
  selector: 'app-navbar',
  standalone: true,
  imports: [CommonModule, RouterLink],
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
      </div>

      <!-- Center Global Search Input with shadcn command style -->
      <div class="nav-center">
        <div class="global-search-container">
          <svg class="search-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            type="text"
            class="global-search-input"
            placeholder="Search telemetry, incidents, events... ⌘K"
            (keydown.enter)="onSearch($event)"
            aria-label="Global Security Search"
          />
          <kbd class="kbd-shortcut">⌘K</kbd>
        </div>

        <div class="threat-status">
          <span class="pulse-dot"></span>
          <span class="threat-label">ENGINE: ADVISORY MODE</span>
        </div>

        <div class="ws-stream-badge" [class.connected]="(ws.connectionStatus$ | async) === 'CONNECTED'" [class.connecting]="(ws.connectionStatus$ | async) === 'CONNECTING'">
          <span class="stream-dot"></span>
          <span class="stream-text">
            {{ (ws.connectionStatus$ | async) === 'CONNECTED' ? 'STREAM: LIVE' : ((ws.connectionStatus$ | async) === 'CONNECTING' ? 'CONNECTING...' : 'OFFLINE') }}
          </span>
        </div>
      </div>

      <!-- Action Controls & User Profile -->
      <div class="nav-right">
        <!-- 1-Click Theme Toggle Button (Pure White Light / Sleek Dark) -->
        <button
          (click)="theme.toggleTheme()"
          class="nav-icon-btn theme-toggle-btn"
          [attr.aria-label]="theme.isDark() ? 'Switch to Light Mode' : 'Switch to Dark Mode'"
          [title]="theme.isDark() ? 'Switch to Pure White Light Mode' : 'Switch to Sleek Dark Mode'"
        >
          <!-- Sun Icon (shown in dark mode) -->
          <svg *ngIf="theme.isDark()" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="5"></circle>
            <line x1="12" y1="1" x2="12" y2="3"></line>
            <line x1="12" y1="21" x2="12" y2="23"></line>
            <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line>
            <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line>
            <line x1="1" y1="12" x2="3" y2="12"></line>
            <line x1="21" y1="12" x2="23" y2="12"></line>
            <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line>
            <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>
          </svg>
          <!-- Moon Icon (shown in light mode) -->
          <svg *ngIf="theme.isLight()" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>
          </svg>
        </button>

        <ng-container *ngIf="auth.isAuthenticated(); else unauthTpl">
          <!-- Real-Time Alerts Notification Button -->
          <div class="notification-wrapper">
            <button (click)="toggleNotifications()" class="nav-icon-btn alert-bell-btn" title="Live SOC Alerts">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
                <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
              </svg>
              <span *ngIf="(ws.activeAlerts$ | async)?.length" class="alert-count-badge">
                {{ (ws.activeAlerts$ | async)?.length }}
              </span>
            </button>

            <!-- Notification Dropdown Panel (shadcn Popover style) -->
            <div *ngIf="showNotifications" class="notifications-dropdown">
              <div class="notif-header">
                <span class="notif-title">Live Alerts ({{ (ws.activeAlerts$ | async)?.length || 0 }})</span>
                <button (click)="ws.clearAllAlerts()" class="btn-clear-all" *ngIf="(ws.activeAlerts$ | async)?.length">Clear</button>
              </div>
              <div class="notif-body">
                <div *ngIf="!(ws.activeAlerts$ | async)?.length" class="notif-empty">
                  No active threat alerts
                </div>
                <div *ngFor="let alert of (ws.activeAlerts$ | async)" class="notif-item" [ngClass]="alert.severity.toLowerCase()">
                  <div class="notif-item-top">
                    <span class="notif-sev-badge">{{ alert.severity }}</span>
                    <span class="notif-time">{{ alert.timestamp | date:'HH:mm:ss' }}</span>
                  </div>
                  <div class="notif-item-title">{{ alert.title }}</div>
                  <div class="notif-item-msg">{{ alert.message }}</div>
                  <button (click)="ws.dismissAlert(alert.id)" class="btn-dismiss">×</button>
                </div>
              </div>
            </div>
          </div>

          <!-- Settings Button -->
          <a routerLink="/settings" class="nav-icon-btn" title="Platform Settings">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="3"></circle>
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
            </svg>
          </a>

          <!-- User Profile Pill -->
          <div class="user-profile-pill">
            <div class="user-avatar-circle" [class.admin]="auth.isSecurityAdmin()">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                <circle cx="12" cy="7" r="4"></circle>
              </svg>
            </div>
            <div class="user-text-col">
              <span class="username">{{ auth.userProfile()?.username || (auth.isSecurityAdmin() ? 'security-admin' : 'security-analyst') }}</span>
              <span class="user-display-email">{{ auth.userProfile()?.email || (auth.isSecurityAdmin() ? 'admin@shieldops.local' : 'analyst@shieldops.local') }}</span>
            </div>
            <span class="user-role-badge" [class.admin]="auth.isSecurityAdmin()">
              {{ auth.isSecurityAdmin() ? 'SEC-ADMIN' : 'ANALYST' }}
            </span>
          </div>

          <!-- Logout Button -->
          <button (click)="logout()" class="nav-icon-btn logout-btn" title="End SOC Session">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
              <polyline points="16 17 21 12 16 7"></polyline>
              <line x1="21" y1="12" x2="9" y2="12"></line>
            </svg>
          </button>
        </ng-container>

        <ng-template #unauthTpl>
          <a routerLink="/login" class="btn btn-primary btn-sm">SOC Login</a>
        </ng-template>
      </div>
    </header>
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

    @media (max-width: 900px) {
      .mobile-toggle-btn {
        display: flex;
      }
    }

    .nav-center {
      display: flex;
      align-items: center;
      gap: 14px;
      flex: 1;
      max-width: 580px;
    }

    .global-search-container {
      position: relative;
      width: 100%;
      max-width: 340px;
      display: flex;
      align-items: center;
    }

    .search-icon {
      position: absolute;
      left: 10px;
      pointer-events: none;
      color: var(--text-muted);
    }

    .global-search-input {
      width: 100%;
      background: var(--bg-muted);
      border: 1px solid var(--border-default);
      color: var(--text-primary);
      border-radius: var(--radius-sm);
      padding: 6px 42px 6px 32px;
      font-size: 12px;
      font-family: var(--font-sans);
      transition: all 0.15s ease-in-out;
    }

    .global-search-input:focus {
      outline: none;
      border-color: var(--border-focus);
      background: var(--bg-card);
      box-shadow: 0 0 0 1px var(--border-focus);
    }

    .kbd-shortcut {
      position: absolute;
      right: 8px;
      font-family: var(--font-mono);
      font-size: 10px;
      color: var(--text-muted);
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: 3px;
      padding: 1px 4px;
      pointer-events: none;
    }

    .threat-status {
      display: flex;
      align-items: center;
      gap: 6px;
      font-size: 10px;
      font-family: var(--font-mono);
      font-weight: 500;
      color: var(--text-muted);
      white-space: nowrap;
    }

    .pulse-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--accent-orange);
      box-shadow: 0 0 6px var(--accent-orange);
      animation: pulse 2s infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.35; }
    }

    .nav-right {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .nav-icon-btn {
      width: 32px;
      height: 32px;
      border-radius: var(--radius-sm);
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      color: var(--text-secondary);
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      transition: all 0.15s ease;
      text-decoration: none;
    }

    .nav-icon-btn:hover {
      background: var(--bg-hover);
      color: var(--text-primary);
      border-color: var(--border-input);
    }

    .theme-toggle-btn {
      color: var(--text-primary);
    }

    .user-profile-pill {
      display: flex;
      align-items: center;
      gap: 8px;
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: var(--radius-sm);
      padding: 4px 10px;
      box-shadow: var(--shadow-card);
    }

    .user-avatar-circle {
      width: 22px;
      height: 22px;
      border-radius: 50%;
      background: var(--bg-muted);
      display: flex;
      align-items: center;
      justify-content: center;
      color: var(--text-secondary);
    }

    .user-avatar-circle.admin {
      background: var(--accent-orange-subtle);
      color: var(--accent-orange);
      border: 1px solid var(--accent-orange-border);
    }

    .user-text-col {
      display: flex;
      flex-direction: column;
      line-height: 1.15;
    }

    .username {
      font-size: 11px;
      font-weight: 600;
      color: var(--text-primary);
    }

    .user-display-email {
      font-size: 9px;
      color: var(--text-muted);
    }

    .user-role-badge {
      font-size: 9px;
      font-weight: 600;
      padding: 1px 5px;
      border-radius: 3px;
      background: var(--sev-low-bg);
      color: var(--sev-low);
      border: 1px solid var(--sev-low-border);
      font-family: var(--font-mono);
    }

    .user-role-badge.admin {
      background: var(--accent-orange-subtle);
      color: var(--accent-orange);
      border-color: var(--accent-orange-border);
    }

    .ws-stream-badge {
      display: flex;
      align-items: center;
      gap: 6px;
      padding: 3px 8px;
      border-radius: var(--radius-full);
      background: var(--bg-muted);
      border: 1px solid var(--border-default);
      font-size: 11px;
      font-family: var(--font-mono);
      font-weight: 500;
      color: var(--text-muted);
    }
    .ws-stream-badge .stream-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--text-muted);
    }
    .ws-stream-badge.connected {
      background: var(--accent-green-subtle);
      border-color: var(--accent-green-border);
      color: var(--accent-green);
    }
    .ws-stream-badge.connected .stream-dot {
      background: var(--accent-green);
      box-shadow: 0 0 6px var(--accent-green);
    }
    .ws-stream-badge.connecting {
      background: var(--accent-amber-subtle);
      border-color: var(--accent-amber-border);
      color: var(--accent-amber);
    }
    .ws-stream-badge.connecting .stream-dot {
      background: var(--accent-amber);
      animation: pulse 1s infinite;
    }

    .notification-wrapper {
      position: relative;
    }
    .alert-bell-btn {
      position: relative;
    }
    .alert-count-badge {
      position: absolute;
      top: -3px;
      right: -3px;
      background: var(--sev-critical);
      color: white;
      font-size: 9px;
      font-weight: 700;
      border-radius: 10px;
      padding: 1px 4px;
      min-width: 14px;
      text-align: center;
      line-height: 12px;
    }
    .notifications-dropdown {
      position: absolute;
      top: 38px;
      right: 0;
      width: 320px;
      max-height: 400px;
      background: var(--bg-card);
      border: 1px solid var(--border-default);
      border-radius: var(--radius-md);
      box-shadow: var(--shadow-lg);
      z-index: 1000;
      display: flex;
      flex-direction: column;
    }
    .notif-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border-subtle);
    }
    .notif-title {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-primary);
    }
    .btn-clear-all {
      background: none;
      border: none;
      color: var(--text-muted);
      font-size: 11px;
      cursor: pointer;
    }
    .btn-clear-all:hover {
      color: var(--text-primary);
    }
    .notif-body {
      overflow-y: auto;
      max-height: 320px;
      padding: 8px;
    }
    .notif-empty {
      padding: 24px;
      text-align: center;
      font-size: 12px;
      color: var(--text-muted);
    }
    .notif-item {
      padding: 10px;
      border-radius: var(--radius-sm);
      margin-bottom: 6px;
      background: var(--bg-muted);
      border: 1px solid var(--border-default);
      border-left: 3px solid var(--border-default);
      position: relative;
    }
    .notif-item.critical {
      border-left-color: var(--sev-critical);
    }
    .notif-item.high {
      border-left-color: var(--sev-high);
    }
    .notif-item.medium {
      border-left-color: var(--sev-medium);
    }
    .notif-item.info {
      border-left-color: var(--sev-low);
    }
    .notif-item-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 4px;
    }
    .notif-sev-badge {
      font-size: 9px;
      font-weight: 700;
      padding: 1px 5px;
      border-radius: 3px;
      background: var(--bg-card);
      color: var(--text-primary);
      border: 1px solid var(--border-default);
    }
    .notif-time {
      font-size: 10px;
      color: var(--text-muted);
      font-family: var(--font-mono);
    }
    .notif-item-title {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-primary);
      margin-bottom: 2px;
    }
    .notif-item-msg {
      font-size: 11px;
      color: var(--text-secondary);
      line-height: 1.35;
    }
    .btn-dismiss {
      position: absolute;
      top: 6px;
      right: 6px;
      background: none;
      border: none;
      color: var(--text-muted);
      font-size: 14px;
      cursor: pointer;
      line-height: 1;
    }
    .btn-dismiss:hover {
      color: var(--text-primary);
    }

    @media (max-width: 800px) {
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
  readonly theme = inject(ThemeService);
  private readonly router = inject(Router);

  showNotifications = false;

  toggleNotifications(): void {
    this.showNotifications = !this.showNotifications;
  }

  logout(): void {
    this.auth.logout();
  }

  onSearch(event: any): void {
    const val = (event?.target?.value || '').trim();
    if (val) {
      this.router.navigate(['/events'], { queryParams: { correlationId: val } });
    }
  }
}
