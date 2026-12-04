import { Routes } from '@angular/router';
import { authGuard } from './core/auth/auth.guard';

export const routes: Routes = [
  {
    path: 'login',
    loadComponent: () => import('./features/login/login.component').then(m => m.LoginComponent)
  },
  // DASHBOARD
  {
    path: 'overview',
    loadComponent: () => import('./features/overview/overview.component').then(m => m.OverviewComponent),
    canActivate: [authGuard]
  },
  // ATTACKS & INVESTIGATION
  {
    path: 'incidents',
    loadComponent: () => import('./features/incidents/incidents-list/incidents-list.component').then(m => m.IncidentsListComponent),
    canActivate: [authGuard]
  },
  {
    path: 'incidents/:id',
    loadComponent: () => import('./features/incidents/incident-detail/incident-detail.component').then(m => m.IncidentDetailComponent),
    canActivate: [authGuard]
  },
  {
    path: 'attacks',
    loadComponent: () => import('./features/attacks/attacks.component').then(m => m.AttacksComponent),
    canActivate: [authGuard]
  },
  {
    path: 'campaigns',
    loadComponent: () => import('./features/campaigns/campaigns.component').then(m => m.CampaignsComponent),
    canActivate: [authGuard]
  },
  {
    path: 'evidence',
    loadComponent: () => import('./features/evidence/evidence.component').then(m => m.EvidenceComponent),
    canActivate: [authGuard]
  },
  {
    path: 'threat-graph',
    loadComponent: () => import('./features/threat-graph/threat-graph.component').then(m => m.ThreatGraphComponent),
    canActivate: [authGuard]
  },
  // API SECURITY
  {
    path: 'api-inventory',
    loadComponent: () => import('./features/api-inventory/api-inventory.component').then(m => m.ApiInventoryComponent),
    canActivate: [authGuard]
  },
  {
    path: 'events',
    loadComponent: () => import('./features/events/events.component').then(m => m.EventsComponent),
    canActivate: [authGuard]
  },
  {
    path: 'api-specs',
    loadComponent: () => import('./features/api-specs/api-specs.component').then(m => m.ApiSpecsComponent),
    canActivate: [authGuard]
  },
  {
    path: 'api-reconciliation',
    loadComponent: () => import('./features/api-reconciliation/api-reconciliation.component').then(m => m.ApiReconciliationComponent),
    canActivate: [authGuard]
  },
  {
    path: 'api-posture',
    loadComponent: () => import('./features/api-posture/api-posture.component').then(m => m.ApiPostureComponent),
    canActivate: [authGuard]
  },
  {
    path: 'validation-guard',
    loadComponent: () => import('./features/validation-guard/schema-validation-guard.component').then(m => m.SchemaValidationGuardComponent),
    canActivate: [authGuard]
  },
  {
    path: 'rate-limit-guard',
    loadComponent: () => import('./features/rate-limit-guard/rate-limit-guard.component').then(m => m.RateLimitGuardComponent),
    canActivate: [authGuard]
  },
  {
    path: 'zero-trust-mesh',
    loadComponent: () => import('./features/zero-trust-mesh/zero-trust-mesh.component').then(m => m.ZeroTrustMeshComponent),
    canActivate: [authGuard]
  },
  {
    path: 'sensitive-data',
    loadComponent: () => import('./features/sensitive-data/sensitive-data.component').then(m => m.SensitiveDataComponent),
    canActivate: [authGuard]
  },
  {
    path: 'data-leakage',
    loadComponent: () => import('./features/data-leakage/data-leakage.component').then(m => m.DataLeakageComponent),
    canActivate: [authGuard]
  },
  {
    path: 'data-access',
    loadComponent: () => import('./features/data-access/data-access.component').then(m => m.DataAccessComponent),
    canActivate: [authGuard]
  },
  {
    path: 'financial-portfolio',
    loadComponent: () => import('./features/financial-portfolio/financial-portfolio.component').then(m => m.FinancialPortfolioComponent),
    canActivate: [authGuard]
  },
  // DETECTION & RESPONSE
  {
    path: 'detection-rules',
    loadComponent: () => import('./features/detection-rules/detection-rules.component').then(m => m.DetectionRulesComponent),
    canActivate: [authGuard]
  },
  {
    path: 'bola-detection',
    loadComponent: () => import('./features/bola-detection/bola-detection.component').then(m => m.BolaDetectionComponent),
    canActivate: [authGuard]
  },
  {
    path: 'policy-decisions',
    loadComponent: () => import('./features/policy-decisions/policy-decisions.component').then(m => m.PolicyDecisionsComponent),
    canActivate: [authGuard]
  },
  {
    path: 'ml-anomalies',
    loadComponent: () => import('./features/ml-anomalies/ml-anomalies.component').then(m => m.MlAnomaliesComponent),
    canActivate: [authGuard]
  },
  {
    path: 'soar-automation',
    loadComponent: () => import('./features/soar/soar-automation.component').then(m => m.SoarAutomationComponent),
    canActivate: [authGuard]
  },
  {
    path: 'self-healing',
    loadComponent: () => import('./features/adversary/self-healing-center.component').then(m => m.SelfHealingCenterComponent),
    canActivate: [authGuard]
  },
  {
    path: 'federation',
    loadComponent: () => import('./features/federation/federation-center.component').then(m => m.FederationCenterComponent),
    canActivate: [authGuard]
  },
  // GOVERNANCE & OPERATIONS
  {
    path: 'audit-history',
    loadComponent: () => import('./features/audit-history/audit-history.component').then(m => m.AuditHistoryComponent),
    canActivate: [authGuard]
  },
  {
    path: 'audit-chain',
    loadComponent: () => import('./features/audit-chain/audit-chain-verifier.component').then(m => m.AuditChainVerifierComponent),
    canActivate: [authGuard]
  },
  {
    path: 'policy-killswitch',
    loadComponent: () => import('./features/policy-killswitch/policy-killswitch.component').then(m => m.PolicyKillSwitchComponent),
    canActivate: [authGuard]
  },
  {
    path: 'system-health',
    loadComponent: () => import('./features/system-health/system-health.component').then(m => m.SystemHealthComponent),
    canActivate: [authGuard]
  },
  {
    path: 'soc-operations',
    loadComponent: () => import('./features/soc-operations/soc-operations.component').then(m => m.SocOperationsComponent),
    canActivate: [authGuard]
  },
  {
    path: 'simulation',
    loadComponent: () => import('./features/simulation/simulation.component').then(m => m.SimulationComponent),
    canActivate: [authGuard]
  },
  {
    path: 'settings',
    loadComponent: () => import('./features/settings/settings.component').then(m => m.SettingsComponent),
    canActivate: [authGuard]
  },
  // Fallbacks
  {
    path: '',
    redirectTo: '/overview',
    pathMatch: 'full'
  },
  {
    path: '**',
    redirectTo: '/overview'
  }
];
