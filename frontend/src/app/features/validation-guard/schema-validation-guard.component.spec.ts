import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { SchemaValidationGuardComponent } from './schema-validation-guard.component';
import { SecurityApiService } from '../../core/services/security-api.service';
import { ValidationDecision, ValidationSummary } from '../../core/models/security.models';

describe('SchemaValidationGuardComponent', () => {
  let component: SchemaValidationGuardComponent;
  let fixture: ComponentFixture<SchemaValidationGuardComponent>;
  let apiSpy: jasmine.SpyObj<SecurityApiService>;

  const mockSummary: ValidationSummary = {
    totalPayloadsValidated: 120,
    massAssignmentBlocked: 4,
    payloadLimitBlocked: 1,
    totalUrlsChecked: 45,
    ssrfBlockedCount: 3,
    recentSsrfBlocked: ['http://169.254.169.254/latest/meta-data/'],
    recentViolations: [
      {
        path: '/api/v1/customers',
        violationCode: 'ERR_MASS_ASSIGNMENT_BLOCKED',
        blockedFields: ['role'],
        timestamp: '2026-12-03T12:00:00Z'
      }
    ]
  };

  const mockBlockedDecision: ValidationDecision = {
    allowed: false,
    violationCode: 'ERR_SSRF_BLOCKED',
    reason: 'Blocked cloud metadata or private IP target.',
    blockedFields: [],
    blockedUrls: ['http://169.254.169.254/latest/meta-data/'],
    evaluatedAt: '2026-12-03T12:05:00Z'
  };

  beforeEach(async () => {
    apiSpy = jasmine.createSpyObj<SecurityApiService>('SecurityApiService', [
      'getValidationSummary',
      'testSsrfUrl',
      'testValidationPayload'
    ]);
    apiSpy.getValidationSummary.and.returnValue(of(mockSummary));
    apiSpy.testSsrfUrl.and.returnValue(of(mockBlockedDecision));
    apiSpy.testValidationPayload.and.returnValue(of({
      allowed: false,
      violationCode: 'ERR_MASS_ASSIGNMENT_BLOCKED',
      reason: 'Restricted field role',
      blockedFields: ['role'],
      blockedUrls: [],
      evaluatedAt: '2026-12-03T12:05:00Z'
    }));

    await TestBed.configureTestingModule({
      imports: [SchemaValidationGuardComponent],
      providers: [{ provide: SecurityApiService, useValue: apiSpy }]
    }).compileComponents();

    fixture = TestBed.createComponent(SchemaValidationGuardComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create and load validation summary metrics', () => {
    expect(component).toBeTruthy();
    expect(apiSpy.getValidationSummary).toHaveBeenCalled();
    expect(component.summary()?.massAssignmentBlocked).toBe(4);
    expect(component.summary()?.ssrfBlockedCount).toBe(3);
  });

  it('should evaluate SSRF URL probes and display decision', () => {
    component.probeUrl = 'http://169.254.169.254/latest/meta-data/';
    component.runUrlProbe();
    expect(apiSpy.testSsrfUrl).toHaveBeenCalledWith('http://169.254.169.254/latest/meta-data/');
    expect(component.urlDecision()?.allowed).toBeFalse();
    expect(component.urlDecision()?.violationCode).toBe('ERR_SSRF_BLOCKED');
  });

  it('should evaluate JSON payload probes for mass assignment', () => {
    component.probePath = '/api/v1/customers';
    component.probeBody = '{"role":"ADMIN"}';
    component.runPayloadProbe();
    expect(apiSpy.testValidationPayload).toHaveBeenCalledWith('/api/v1/customers', '{"role":"ADMIN"}');
    expect(component.payloadDecision()?.allowed).toBeFalse();
    expect(component.payloadDecision()?.blockedFields).toContain('role');
  });
});
