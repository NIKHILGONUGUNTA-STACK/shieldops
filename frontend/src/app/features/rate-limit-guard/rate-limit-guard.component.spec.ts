import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { RateLimitGuardComponent } from './rate-limit-guard.component';
import { SecurityApiService } from '../../core/services/security-api.service';
import { RateLimitDecision, RateLimitMetrics, RateLimitPolicy } from '../../core/models/security.models';

describe('RateLimitGuardComponent', () => {
  let component: RateLimitGuardComponent;
  let fixture: ComponentFixture<RateLimitGuardComponent>;
  let apiSpy: jasmine.SpyObj<SecurityApiService>;

  const mockMetrics: RateLimitMetrics = {
    totalEvaluated: 400,
    totalAllowed: 385,
    totalShed: 15,
    fallbackActivations: 2,
    activeLocalBuckets: 6,
    policies: [
      { tier: 'DEFAULT', requestsPerWindow: 120, windowSeconds: 60, enabled: true },
      { tier: 'AUTH', requestsPerWindow: 20, windowSeconds: 60, enabled: true }
    ],
    recentShedEvents: [
      {
        bucketKey: 'aegis:rl:ip:198.51.100.10:tier:AUTH',
        tier: 'AUTH',
        path: '/api/v1/auth/login',
        mode: 'LOCAL_FALLBACK',
        retryAfterSeconds: 42,
        timestamp: '2026-12-03T12:15:00Z'
      }
    ]
  };

  const mockProbeDecision: RateLimitDecision = {
    allowed: false,
    limit: 20,
    remaining: 0,
    resetEpochSeconds: 1796300000,
    retryAfterSeconds: 42,
    bucketKey: 'aegis:rl:ip:198.51.100.10:tier:AUTH',
    tier: 'AUTH',
    mode: 'LOCAL_FALLBACK'
  };

  beforeEach(async () => {
    apiSpy = jasmine.createSpyObj<SecurityApiService>('SecurityApiService', [
      'getRateLimitMetrics',
      'upsertRateLimitPolicy',
      'probeRateLimit'
    ]);
    apiSpy.getRateLimitMetrics.and.returnValue(of(mockMetrics));
    apiSpy.upsertRateLimitPolicy.and.returnValue(of({ tier: 'AUTH', requestsPerWindow: 10, windowSeconds: 60, enabled: true } as RateLimitPolicy));
    apiSpy.probeRateLimit.and.returnValue(of(mockProbeDecision));

    await TestBed.configureTestingModule({
      imports: [RateLimitGuardComponent],
      providers: [{ provide: SecurityApiService, useValue: apiSpy }]
    }).compileComponents();

    fixture = TestBed.createComponent(RateLimitGuardComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create and load rate limit metrics', () => {
    expect(component).toBeTruthy();
    expect(apiSpy.getRateLimitMetrics).toHaveBeenCalled();
    expect(component.metrics()?.totalShed).toBe(15);
  });

  it('should upsert tier policy and refresh metrics', () => {
    component.policyForm = { tier: 'AUTH', requestsPerWindow: 10, windowSeconds: 60, enabled: true };
    component.savePolicy();
    expect(apiSpy.upsertRateLimitPolicy).toHaveBeenCalledWith({
      tier: 'AUTH',
      requestsPerWindow: 10,
      windowSeconds: 60,
      enabled: true
    });
    expect(component.policySavedMessage()).toContain('AUTH');
  });

  it('should simulate burst probe and show 429 shed decision', () => {
    component.probeIp = '198.51.100.10';
    component.probePath = '/api/v1/auth/login';
    component.runProbe();
    expect(apiSpy.probeRateLimit).toHaveBeenCalledWith('198.51.100.10', '/api/v1/auth/login');
    expect(component.probeDecision()?.allowed).toBeFalse();
    expect(component.probeDecision()?.retryAfterSeconds).toBe(42);
  });
});
