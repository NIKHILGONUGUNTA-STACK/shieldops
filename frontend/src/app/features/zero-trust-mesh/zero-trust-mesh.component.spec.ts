import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { ZeroTrustMeshComponent } from './zero-trust-mesh.component';
import { SecurityApiService } from '../../core/services/security-api.service';
import { MeshAttestationResult, MeshMtlsStatus } from '../../core/models/security.models';

describe('ZeroTrustMeshComponent', () => {
  let component: ZeroTrustMeshComponent;
  let fixture: ComponentFixture<ZeroTrustMeshComponent>;
  let apiSpy: jasmine.SpyObj<SecurityApiService>;

  const mockStatus: MeshMtlsStatus = {
    strictMtlsEnabled: true,
    trustDomain: 'cluster.local',
    allowedSpiffePrefix: 'spiffe://cluster.local/ns/aegis/sa/',
    totalChecked: 88,
    verifiedCount: 86,
    rejectedCount: 2,
    verifiedPeers: [
      {
        spiffeId: 'spiffe://cluster.local/ns/aegis/sa/aegis-gateway',
        trustDomain: 'cluster.local',
        verifiedCalls: 86,
        lastSeenAt: '2026-12-04T12:00:00Z'
      }
    ],
    recentRejections: [
      {
        code: 'ERR_MTLS_SPIFFE_UNTRUSTED',
        spiffeId: 'spiffe://evil.cluster/ns/rogue/sa/pod',
        reason: 'Untrusted SPIFFE identity',
        timestamp: '2026-12-04T11:55:00Z'
      }
    ],
    checkedAt: '2026-12-04T12:00:00Z'
  };

  const mockAttestation: MeshAttestationResult = {
    allowed: true,
    spiffeId: 'spiffe://cluster.local/ns/aegis/sa/aegis-gateway',
    code: 'VERIFIED',
    reason: 'Valid SPIFFE workload certificate attested.'
  };

  beforeEach(async () => {
    apiSpy = jasmine.createSpyObj<SecurityApiService>('SecurityApiService', [
      'getMeshMtlsStatus',
      'verifyMeshXfcc'
    ]);
    apiSpy.getMeshMtlsStatus.and.returnValue(of(mockStatus));
    apiSpy.verifyMeshXfcc.and.returnValue(of(mockAttestation));

    await TestBed.configureTestingModule({
      imports: [ZeroTrustMeshComponent],
      providers: [{ provide: SecurityApiService, useValue: apiSpy }]
    }).compileComponents();

    fixture = TestBed.createComponent(ZeroTrustMeshComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create and load mesh mTLS status', () => {
    expect(component).toBeTruthy();
    expect(apiSpy.getMeshMtlsStatus).toHaveBeenCalled();
    expect(component.status()?.strictMtlsEnabled).toBeTrue();
    expect(component.status()?.verifiedCount).toBe(86);
  });

  it('should verify XFCC SPIFFE header and update result', () => {
    component.probeXfcc = 'URI=spiffe://cluster.local/ns/aegis/sa/aegis-gateway';
    component.runXfccProbe();
    expect(apiSpy.verifyMeshXfcc).toHaveBeenCalledWith('URI=spiffe://cluster.local/ns/aegis/sa/aegis-gateway');
    expect(component.probeResult()?.allowed).toBeTrue();
    expect(component.probeResult()?.code).toBe('VERIFIED');
  });
});
