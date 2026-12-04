import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { AuditChainVerifierComponent } from './audit-chain-verifier.component';
import { SecurityApiService } from '../../core/services/security-api.service';
import { AuditLedgerSummary, ChainVerificationResult, KeyRotationStatus } from '../../core/models/security.models';

describe('AuditChainVerifierComponent', () => {
  let component: AuditChainVerifierComponent;
  let fixture: ComponentFixture<AuditChainVerifierComponent>;
  let apiSpy: jasmine.SpyObj<SecurityApiService>;

  const mockVerification: ChainVerificationResult = {
    status: 'INTACT',
    verifiedCount: 2,
    totalEntries: 2,
    tamperedSeqIndex: null,
    latestHash: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
    message: 'All 2 ledger entries verified with intact SHA-256 chain.',
    verifiedAt: '2026-12-04T13:00:00Z'
  };

  const mockLedger: AuditLedgerSummary = {
    verification: mockVerification,
    entries: [
      {
        seqIndex: 2,
        actor: 'admin@aegis',
        action: 'KEY_ROTATION',
        target: 'internal-trust-hmac',
        payloadSummary: 'Rotated signing key to version 2',
        prevHash: '1111',
        entryHash: 'abcdef1234567890',
        createdAtIso: '2026-12-04T12:59:00Z'
      }
    ]
  };

  const mockRotation: KeyRotationStatus = {
    keyVersion: 2,
    graceWindowActive: true,
    lastRotatedAt: '2026-12-04T12:59:00Z'
  };

  beforeEach(async () => {
    apiSpy = jasmine.createSpyObj<SecurityApiService>('SecurityApiService', [
      'getAuditLedger',
      'verifyAuditChain',
      'getKeyRotationStatus',
      'rotateSigningKey'
    ]);
    apiSpy.getAuditLedger.and.returnValue(of(mockLedger));
    apiSpy.verifyAuditChain.and.returnValue(of(mockVerification));
    apiSpy.getKeyRotationStatus.and.returnValue(of(mockRotation));
    apiSpy.rotateSigningKey.and.returnValue(of({ keyVersion: 3, graceWindowActive: true, lastRotatedAt: '2026-12-04T13:05:00Z' }));

    await TestBed.configureTestingModule({
      imports: [AuditChainVerifierComponent],
      providers: [{ provide: SecurityApiService, useValue: apiSpy }]
    }).compileComponents();

    fixture = TestBed.createComponent(AuditChainVerifierComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create and load audit ledger and rotation status', () => {
    expect(component).toBeTruthy();
    expect(apiSpy.getAuditLedger).toHaveBeenCalled();
    expect(component.verification()?.status).toBe('INTACT');
    expect(component.rotationStatus()?.keyVersion).toBe(2);
  });

  it('should verify SHA-256 chain on demand', () => {
    component.runVerification();
    expect(apiSpy.verifyAuditChain).toHaveBeenCalled();
    expect(component.verification()?.verifiedCount).toBe(2);
  });

  it('should rotate signing key and update status', () => {
    component.newSecret = 'super-secure-rotated-hmac-secret-key!';
    component.rotateKey();
    expect(apiSpy.rotateSigningKey).toHaveBeenCalledWith('super-secure-rotated-hmac-secret-key!');
    expect(component.rotationStatus()?.keyVersion).toBe(3);
  });
});
