import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { ThreatGraphComponent } from './threat-graph.component';
import { SecurityApiService } from '../../core/services/security-api.service';
import {
  SecurityGraphTopology,
  SyndicateCluster,
  BlastRadiusReport,
  GraphNode,
  GraphEdge
} from '../../core/models/security.models';

describe('ThreatGraphComponent', () => {
  let component: ThreatGraphComponent;
  let fixture: ComponentFixture<ThreatGraphComponent>;
  let apiSpy: jasmine.SpyObj<SecurityApiService>;

  const mockNodes: GraphNode[] = [
    {
      id: 'ip:198.51.100.24',
      nodeType: 'IP_ADDRESS',
      label: '198.51.100.24',
      riskScore: 88.0,
      clusterId: 'SYND-RING-001',
      centralityScore: 0.5,
      metadata: { location: 'Frankfurt' }
    },
    {
      id: 'sub:attacker-1',
      nodeType: 'JWT_SUBJECT',
      label: 'Attacker Alpha',
      riskScore: 95.0,
      clusterId: 'SYND-RING-001',
      centralityScore: 0.75,
      metadata: {}
    },
    {
      id: 'acc:ACC-MULE-1',
      nodeType: 'ACCOUNT_ID',
      label: 'Account ACC-MULE-1',
      riskScore: 70.0,
      clusterId: 'SYND-RING-002',
      centralityScore: 0.25,
      metadata: { balance: 10000 }
    }
  ];

  const mockEdges: GraphEdge[] = [
    {
      id: 'ip:198.51.100.24->AUTHED_FROM->sub:attacker-1',
      source: 'ip:198.51.100.24',
      target: 'sub:attacker-1',
      edgeType: 'AUTHED_FROM',
      weight: 3.0,
      eventCount: 10,
      lastObservedAt: '2026-11-29T12:00:00Z',
      metadata: {}
    }
  ];

  const getMockClusters = (): SyndicateCluster[] => [
    {
      id: 'SYND-RING-001',
      name: 'Syndicate Ring #001 (DISTRIBUTED BOLA SYNDICATE)',
      riskScore: 92.5,
      nodeIds: ['ip:198.51.100.24', 'sub:attacker-1'],
      primaryThreatVector: 'DISTRIBUTED_BOLA_SYNDICATE',
      distinctIps: 1,
      distinctAccounts: 0,
      totalFinancialVolumeUsd: 0.0,
      totalFinancialVolumeInr: 0.0,
      quarantined: false,
      detectedAt: '2026-11-29T12:00:00Z'
    },
    {
      id: 'SYND-RING-002',
      name: 'Syndicate Ring #002 (MONEY MULE TRANSFER RING)',
      riskScore: 80.0,
      nodeIds: ['acc:ACC-MULE-1'],
      primaryThreatVector: 'MONEY_MULE_TRANSFER_RING',
      distinctIps: 0,
      distinctAccounts: 1,
      totalFinancialVolumeUsd: 14500.0,
      totalFinancialVolumeInr: 1218000.0,
      quarantined: true,
      detectedAt: '2026-11-29T12:00:00Z'
    }
  ];

  const getMockTopology = (): SecurityGraphTopology => ({
    nodes: [...mockNodes],
    edges: [...mockEdges],
    clusters: getMockClusters(),
    totalNodes: mockNodes.length,
    totalEdges: mockEdges.length,
    totalClusters: 2,
    analyzedAt: '2026-11-29T12:00:00Z'
  });

  const mockBlastRadius: BlastRadiusReport = {
    seedNodeId: 'sub:attacker-1',
    seedNodeType: 'JWT_SUBJECT',
    totalReachableNodes: 2,
    reachableAccounts: ['ACC-MULE-1'],
    estimatedFinancialExposureUsd: 14500.0,
    estimatedFinancialExposureInr: 1218000.0,
    compromisedEntities: ['ACCOUNT_ID:ACC-MULE-1'],
    maxHopDepth: 2,
    quarantineCandidateNodeIds: ['sub:attacker-1', 'acc:ACC-MULE-1']
  };

  beforeEach(async () => {
    apiSpy = jasmine.createSpyObj('SecurityApiService', [
      'getGraphTopology',
      'getSyndicates',
      'getBlastRadius',
      'quarantineSyndicate'
    ]);

    apiSpy.getGraphTopology.and.returnValue(of(getMockTopology()));
    apiSpy.getSyndicates.and.returnValue(of(getMockClusters()));
    apiSpy.getBlastRadius.and.returnValue(of(mockBlastRadius));
    apiSpy.quarantineSyndicate.and.returnValue(of(undefined as any));

    await TestBed.configureTestingModule({
      imports: [ThreatGraphComponent],
      providers: [
        { provide: SecurityApiService, useValue: apiSpy }
      ]
    }).compileComponents();

    fixture = TestBed.createComponent(ThreatGraphComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create ThreatGraphComponent and initialize topology and syndicates', () => {
    expect(component).toBeTruthy();
    expect(component.topology).toEqual(getMockTopology());
    expect(component.syndicates.length).toBe(2);
    expect(component.quarantinedCount).toBe(1);
    expect(component.visualNodes.length).toBe(3);
  });

  it('should switch tabs and display syndicate ring cards', () => {
    component.activeTab = 'syndicates';
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.syndicate-card')).toBeTruthy();
    expect(compiled.textContent).toContain('DISTRIBUTED_BOLA_SYNDICATE');
    expect(compiled.textContent).toContain('MONEY_MULE_TRANSFER_RING');
  });

  it('should select node and trigger blast radius evaluation', () => {
    const targetNode = mockNodes[1];
    component.selectNode(targetNode);
    expect(component.selectedNode).toBe(targetNode);
    expect(apiSpy.getBlastRadius).toHaveBeenCalledWith('sub:attacker-1', 3);
    expect(component.selectedBlastRadius).toEqual(mockBlastRadius);
  });

  it('should quarantine a syndicate ring via SOAR action', () => {
    component.quarantineRing('SYND-RING-001');
    expect(apiSpy.quarantineSyndicate).toHaveBeenCalledWith('SYND-RING-001');
    const ring = component.syndicates.find(s => s.id === 'SYND-RING-001');
    expect(ring?.quarantined).toBeTrue();
    expect(component.quarantinedCount).toBe(2);
  });
});
