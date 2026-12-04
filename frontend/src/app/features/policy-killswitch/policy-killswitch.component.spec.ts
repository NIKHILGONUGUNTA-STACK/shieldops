import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { PolicyKillSwitchComponent } from './policy-killswitch.component';
import { SecurityApiService } from '../../core/services/security-api.service';
import { PolicyControlStatus, PolicyRollbackResult } from '../../core/models/security.models';

describe('PolicyKillSwitchComponent', () => {
  let component: PolicyKillSwitchComponent;
  let fixture: ComponentFixture<PolicyKillSwitchComponent>;
  let apiSpy: jasmine.SpyObj<SecurityApiService>;

  const mockEnforcing: PolicyControlStatus = {
    enforcementMode: 'ENFORCING',
    shadowAuditOnly: false,
    updatedBy: 'system',
    reason: 'Default production enforcement',
    updatedAtIso: '2026-12-04T14:00:00Z',
    rollbackCount: 0,
    activeWafBanCount: 2,
    activeWorkflowRuleCount: 3,
    persistedPolicies: [
      {
        policyId: 'POL-CANARY-1',
        policyType: 'WORKFLOW_RULE',
        targetPattern: '/api/v1/transfers',
        status: 'ACTIVE',
        payloadJson: '{}',
        updatedAtIso: '2026-12-04T14:00:00Z'
      }
    ],
    persistedWafBans: []
  };

  const mockShadow: PolicyControlStatus = {
    ...mockEnforcing,
    enforcementMode: 'SHADOW_AUDIT_ONLY',
    shadowAuditOnly: true,
    updatedBy: 'sec-admin',
    reason: 'Canary SLA protection'
  };

  const mockRollback: PolicyRollbackResult = {
    ruleId: 'POL-CANARY-1',
    status: 'ROLLED_BACK',
    removedFromWorkflow: true,
    revokedFromWaf: false,
    persistedPolicyUpdated: true,
    reason: 'Rolled back via Kill-Switch Console',
    rolledBackAt: '2026-12-04T14:05:00Z'
  };

  beforeEach(async () => {
    apiSpy = jasmine.createSpyObj<SecurityApiService>('SecurityApiService', [
      'getPolicyControlStatus',
      'togglePolicyKillSwitch',
      'rollbackPolicyRule'
    ]);
    apiSpy.getPolicyControlStatus.and.returnValue(of(mockEnforcing));
    apiSpy.togglePolicyKillSwitch.and.returnValue(of(mockShadow));
    apiSpy.rollbackPolicyRule.and.returnValue(of(mockRollback));

    await TestBed.configureTestingModule({
      imports: [PolicyKillSwitchComponent],
      providers: [{ provide: SecurityApiService, useValue: apiSpy }]
    }).compileComponents();

    fixture = TestBed.createComponent(PolicyKillSwitchComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create and load policy control status', () => {
    expect(component).toBeTruthy();
    expect(apiSpy.getPolicyControlStatus).toHaveBeenCalled();
    expect(component.status()?.enforcementMode).toBe('ENFORCING');
  });

  it('should toggle kill-switch to SHADOW_AUDIT_ONLY', () => {
    component.killSwitchReason = 'Canary SLA protection';
    component.setKillSwitch(true);
    expect(apiSpy.togglePolicyKillSwitch).toHaveBeenCalledWith(true, 'Canary SLA protection');
    expect(component.status()?.enforcementMode).toBe('SHADOW_AUDIT_ONLY');
  });

  it('should rollback a persisted runtime policy', () => {
    component.rollbackRule('POL-CANARY-1');
    expect(apiSpy.rollbackPolicyRule).toHaveBeenCalledWith('POL-CANARY-1', 'Rolled back via Kill-Switch Console');
    expect(component.lastRollback()?.status).toBe('ROLLED_BACK');
  });
});
