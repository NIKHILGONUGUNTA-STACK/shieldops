import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { SecurityApiService } from './security-api.service';
import { environment } from '../../../environments/environment';
import {
  SecurityOverview,
  SecurityEventPageResponse,
  IncidentResponse,
  EvidenceResponse,
  IncidentStatusHistoryResponse,
  PolicyDecisionResponse
} from '../models/security.models';

describe('SecurityApiService', () => {
  let service: SecurityApiService;
  let httpTesting: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        SecurityApiService,
        provideHttpClient(),
        provideHttpClientTesting()
      ]
    });

    service = TestBed.inject(SecurityApiService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  describe('getOverview', () => {
    it('should query /api/v1/security/overview with windowHours param', () => {
      const mockOverview: SecurityOverview = {
        totalEvents24h: 1250,
        totalAnomalies24h: 42,
        activeIncidentsCount: 3,
        incidentsBySeverity: { HIGH: 2, CRITICAL: 1 },
        incidentsByCategory: { BOLA: 3 },
        recentIncidents: [],
        topRulesTriggered: [{ ruleId: 'RULE-BOLA-01', count: 12 }],
        eventVolumeTrend: [{ bucketTime: '2026-10-27T00:00:00Z', eventCount: 100 }]
      };

      service.getOverview(48).subscribe(data => {
        expect(data.totalEvents24h).toBe(1250);
        expect(data.activeIncidentsCount).toBe(3);
        expect(data.topRulesTriggered.length).toBe(1);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/overview?windowHours=48`);
      expect(req.request.method).toBe('GET');
      req.flush(mockOverview);
    });
  });

  describe('getEvents', () => {
    it('should query /api/v1/security/events with composite filters', () => {
      const mockEventsPage: SecurityEventPageResponse = {
        events: [],
        page: 1,
        size: 50,
        totalElements: 0,
        totalPages: 0,
        first: true,
        last: true
      };

      service.getEvents({ statusCode: 403, customerId: 'cust-123', page: 1, size: 50 }).subscribe(data => {
        expect(data.page).toBe(1);
        expect(data.size).toBe(50);
      });

      const req = httpTesting.expectOne(req =>
        req.url === `${environment.apiBaseUrl}/api/v1/security/events` &&
        req.params.get('statusCode') === '403' &&
        req.params.get('customerId') === 'cust-123' &&
        req.params.get('page') === '1' &&
        req.params.get('size') === '50'
      );
      expect(req.request.method).toBe('GET');
      req.flush(mockEventsPage);
    });
  });

  describe('getEventById', () => {
    it('should query single event by ID', () => {
      service.getEventById('evt-001').subscribe(event => {
        expect(event.id).toBe('evt-001');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/events/evt-001`);
      expect(req.request.method).toBe('GET');
      req.flush({ id: 'evt-001', httpMethod: 'GET', statusCode: 200 });
    });
  });

  describe('getIncidents', () => {
    it('should query /api/v1/security/incidents with filter and sorting params', () => {
      service.getIncidents({ status: 'OPEN', severity: 'CRITICAL', sortField: 'created_at', sortDirection: 'desc' }).subscribe();

      const req = httpTesting.expectOne(req =>
        req.url === `${environment.apiBaseUrl}/api/v1/security/incidents` &&
        req.params.get('status') === 'OPEN' &&
        req.params.get('severity') === 'CRITICAL' &&
        req.params.get('sortBy') === 'created_at' &&
        req.params.get('sortDirection') === 'DESC'
      );
      expect(req.request.method).toBe('GET');
      req.flush({ incidents: [], page: 0, size: 20, totalElements: 0, totalPages: 0, first: true, last: true });
    });
  });

  describe('getIncidentEvidence', () => {
    it('should retrieve evidence for an incident', () => {
      const mockEvidence: EvidenceResponse[] = [
        {
          id: 'ev-1',
          incidentId: 'inc-1',
          ruleId: 'RULE-BOLA-01',
          ruleVersion: '1.0.0',
          evaluatedAt: '2026-10-27T00:00:00Z',
          confidenceScore: 0.95,
          severity: 'HIGH',
          triggerCondition: '3 cross-resource unauthorized attempts',
          distinctResourcesCount: 3,
          contributingEventIds: ['evt-1', 'evt-2', 'evt-3'],
          mitreTechnique: 'T1078.004',
          createdAt: '2026-10-27T00:00:00Z'
        }
      ];

      service.getIncidentEvidence('inc-1').subscribe(evidence => {
        expect(evidence.length).toBe(1);
        expect(evidence[0].confidenceScore).toBe(0.95);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/incidents/inc-1/evidence`);
      expect(req.request.method).toBe('GET');
      req.flush(mockEvidence);
    });
  });

  describe('updateIncidentStatus', () => {
    it('should send PATCH request with status and mandatory reason', () => {
      service.updateIncidentStatus('inc-1', {
        targetStatus: 'INVESTIGATING',
        reason: 'Analyst assigned and actively reviewing telemetry logs'
      }).subscribe(res => {
        expect(res.status).toBe('INVESTIGATING');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/incidents/inc-1/status`);
      expect(req.request.method).toBe('PATCH');
      expect(req.request.body.targetStatus).toBe('INVESTIGATING');
      expect(req.request.body.reason).toContain('Analyst assigned');
      req.flush({ id: 'inc-1', status: 'INVESTIGATING' });
    });
  });

  describe('getSystemHealth', () => {
    it('should query /actuator/health for live platform health', () => {
      service.getSystemHealth().subscribe(health => {
        expect(health.status).toBe('UP');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/actuator/health`);
      expect(req.request.method).toBe('GET');
      req.flush({ status: 'UP', groups: ['liveness', 'readiness'] });
    });
  });

  describe('getRecentPolicyDecisions', () => {
    it('should query /api/v1/security/policy-decisions with page and size', () => {
      service.getRecentPolicyDecisions(0, 20).subscribe(decisions => {
        expect(decisions.length).toBe(1);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/policy-decisions?page=0&size=20`);
      expect(req.request.method).toBe('GET');
      req.flush([{ id: 'pd-1', recommendedAction: 'LOG_ALERT', reason: 'Advisory logging only' }]);
    });
  });

  describe('getDiscoveredEndpoints', () => {
    it('should query /api/v1/security/discovery/endpoints with filter params', () => {
      const mockDiscovery = {
        content: [
          {
            id: 'ep_test123',
            httpMethod: 'GET',
            routeTemplate: '/api/v1/customers/{customerId}',
            serviceName: 'customer-service',
            firstObservedAt: '2026-10-28T10:00:00Z',
            lastObservedAt: '2026-10-28T10:30:00Z',
            totalRequests: 42,
            statusDistribution: { '2xx': 40, '4xx': 2, '5xx': 0 },
            distinctStatusCodes: [200, 404],
            averageLatencyMs: 25.4
          }
        ],
        page: 0,
        size: 20,
        totalElements: 1,
        totalPages: 1,
        hasNext: false,
        hasPrevious: false,
        totalObservedEndpoints: 1,
        totalObservedRequests: 42,
        totalMonitoredServices: 1
      };

      service.getDiscoveredEndpoints({
        page: 0,
        size: 20,
        method: 'GET',
        service: 'customer-service',
        search: 'customers'
      }).subscribe(res => {
        expect(res.totalElements).toBe(1);
        expect(res.content[0].routeTemplate).toBe('/api/v1/customers/{customerId}');
        expect(res.content[0].serviceName).toBe('customer-service');
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/discovery/endpoints'));
      expect(req.request.method).toBe('GET');
      expect(req.request.params.get('method')).toBe('GET');
      expect(req.request.params.get('service')).toBe('customer-service');
      expect(req.request.params.get('search')).toBe('customers');
      req.flush(mockDiscovery);
    });

    it('should query single endpoint by ID', () => {
      service.getDiscoveredEndpointById('ep_123').subscribe(ep => {
        expect(ep.id).toBe('ep_123');
        expect(ep.httpMethod).toBe('POST');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/discovery/endpoints/ep_123`);
      expect(req.request.method).toBe('GET');
      req.flush({
        id: 'ep_123',
        httpMethod: 'POST',
        routeTemplate: '/api/v1/transfers',
        serviceName: 'transaction-service',
        firstObservedAt: '2026-10-28T10:00:00Z',
        lastObservedAt: '2026-10-28T10:30:00Z',
        totalRequests: 10,
        statusDistribution: { '2xx': 10 },
        distinctStatusCodes: [200],
        averageLatencyMs: 45.0
      });
    });
  });

  describe('OpenAPI Specifications API', () => {
    it('should upload a specification file via POST /api/v1/security/specs/upload', () => {
      const mockFile = new File(['{"openapi":"3.0.0"}'], 'spec.json', { type: 'application/json' });
      const mockResponse = {
        id: 'spec-1',
        name: 'Customer API',
        version: '1.0.0',
        openapiVersion: '3.0.0',
        sourceFilename: 'spec.json',
        format: 'JSON',
        status: 'VALID',
        operationCount: 5,
        pathCount: 3,
        validationSummary: 'Valid',
        importedAt: '2026-10-28T12:00:00Z',
        importedBy: 'admin',
        contentHash: 'hash-1'
      };

      service.uploadSpecification(mockFile).subscribe(res => {
        expect(res.id).toBe('spec-1');
        expect(res.name).toBe('Customer API');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/specs/upload`);
      expect(req.request.method).toBe('POST');
      expect(req.request.body instanceof FormData).toBeTrue();
      req.flush(mockResponse);
    });

    it('should query specifications page via GET /api/v1/security/specs', () => {
      const mockPage = {
        content: [],
        page: 0,
        size: 10,
        totalElements: 0,
        totalPages: 0,
        hasNext: false,
        hasPrevious: false,
        totalSpecifications: 0,
        totalOperations: 0
      };

      service.getSpecifications({ page: 0, size: 10, search: 'customer' }).subscribe(res => {
        expect(res.totalElements).toBe(0);
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/specs') && r.params.get('search') === 'customer');
      expect(req.request.method).toBe('GET');
      req.flush(mockPage);
    });

    it('should query single spec by ID via GET /api/v1/security/specs/{id}', () => {
      service.getSpecificationById('spec-123').subscribe(res => {
        expect(res.id).toBe('spec-123');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/specs/spec-123`);
      expect(req.request.method).toBe('GET');
      req.flush({ id: 'spec-123', name: 'Test Spec' });
    });

    it('should query spec operations via GET /api/v1/security/specs/{id}/operations', () => {
      service.getSpecificationOperations('spec-123').subscribe(ops => {
        expect(ops.length).toBe(1);
        expect(ops[0].httpMethod).toBe('GET');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/specs/spec-123/operations`);
      expect(req.request.method).toBe('GET');
      req.flush([{
        id: 'op-1',
        specificationId: 'spec-123',
        httpMethod: 'GET',
        pathPattern: '/api/v1/users',
        normalizedRoute: '/api/v1/users',
        operationId: 'listUsers',
        summary: 'List users',
        description: null,
        tags: 'Users',
        deprecated: false,
        serviceBoundary: 'user-service'
      }]);
    });

    it('should delete a specification via DELETE /api/v1/security/specs/{id}', () => {
      service.deleteSpecification('spec-123').subscribe();

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/specs/spec-123`);
      expect(req.request.method).toBe('DELETE');
      req.flush(null);
    });
  });

  describe('API Reconciliation API', () => {
    it('should query /api/v1/security/reconciliation with composite filters', () => {
      const mockReconciliationPage = {
        content: [],
        page: 0,
        size: 20,
        totalElements: 0,
        totalPages: 0,
        hasNext: false,
        hasPrevious: false,
        summary: {
          matchedCount: 0,
          observedUndocumentedCount: 0,
          documentedUnobservedCount: 0,
          methodMismatchCount: 0,
          ambiguousCount: 0,
          totalEvaluated: 0,
          coveragePercentage: 0,
          windowHours: 24,
          windowStart: '2026-10-28T12:00:00Z',
          windowEnd: '2026-10-29T12:00:00Z',
          specificationId: null,
          specificationName: null
        }
      };

      service.getReconciliation({
        page: 0,
        size: 20,
        category: 'MATCHED',
        service: 'customer-service',
        windowHours: 48,
        search: 'customer'
      }).subscribe(res => {
        expect(res.totalElements).toBe(0);
        expect(res.summary.windowHours).toBe(24);
      });

      const req = httpTesting.expectOne(r =>
        r.url === `${environment.apiBaseUrl}/api/v1/security/reconciliation` &&
        r.params.get('category') === 'MATCHED' &&
        r.params.get('service') === 'customer-service' &&
        r.params.get('windowHours') === '48' &&
        r.params.get('search') === 'customer'
      );
      expect(req.request.method).toBe('GET');
      req.flush(mockReconciliationPage);
    });

    it('should query /api/v1/security/reconciliation/summary', () => {
      const mockSummary = {
        matchedCount: 5,
        observedUndocumentedCount: 2,
        documentedUnobservedCount: 3,
        methodMismatchCount: 1,
        ambiguousCount: 0,
        totalEvaluated: 11,
        coveragePercentage: 62.5,
        windowHours: 72,
        windowStart: '2026-10-26T12:00:00Z',
        windowEnd: '2026-10-29T12:00:00Z',
        specificationId: 'spec-1',
        specificationName: 'Customer API'
      };

      service.getReconciliationSummary({ specId: 'spec-1', windowHours: 72 }).subscribe(res => {
        expect(res.matchedCount).toBe(5);
        expect(res.coveragePercentage).toBe(62.5);
      });

      const req = httpTesting.expectOne(r =>
        r.url === `${environment.apiBaseUrl}/api/v1/security/reconciliation/summary` &&
        r.params.get('specId') === 'spec-1' &&
        r.params.get('windowHours') === '72'
      );
      expect(req.request.method).toBe('GET');
      req.flush(mockSummary);
    });

    it('should query /api/v1/security/reconciliation with priority filter', () => {
      service.getReconciliation({ priority: 'HIGH' }).subscribe(res => {
        expect(res).toBeTruthy();
      });

      const req = httpTesting.expectOne(r =>
        r.url === `${environment.apiBaseUrl}/api/v1/security/reconciliation` &&
        r.params.get('priority') === 'HIGH'
      );
      expect(req.request.method).toBe('GET');
      req.flush({ content: [], page: 0, size: 20, totalElements: 0, totalPages: 0, hasNext: false, hasPrevious: false, summary: {} });
    });

    it('should query /api/v1/security/reconciliation/{id} for investigation details', () => {
      const mockInvestigation = {
        id: 'rec_test_1',
        httpMethod: 'POST',
        normalizedRoute: '/api/v1/accounts/secret',
        pathPattern: '/api/v1/accounts/secret',
        category: 'OBSERVED_UNDOCUMENTED',
        priority: 'HIGH',
        priorityScore: 65,
        priorityRuleVersion: 'v1.0.0',
        contributingFactors: [
          { factorId: 'FACTOR_CATEGORY', factorName: 'Finding Category Base', scoreDelta: 35, rationale: 'Undocumented route' }
        ],
        matchingConfidence: 'HIGH',
        confidenceRationale: 'Exact match',
        confirmedVulnerability: false,
        serviceBoundary: 'account-service',
        specification: null,
        telemetryEvidence: {
          totalRequests: 100,
          firstObservedAt: '2026-10-30T10:00:00Z',
          lastObservedAt: '2026-10-31T10:00:00Z',
          statusDistribution: { '2xx': 100 },
          authFailureCount: 0,
          anomalyEventCount: 0,
          distinctStatusCodes: [200]
        },
        windowHours: 24,
        windowStart: '2026-10-30T10:00:00Z',
        windowEnd: '2026-10-31T10:00:00Z',
        declaredMethodsForRoute: [],
        observedMethodsForRoute: ['POST'],
        linkedIncidents: [],
        explicitLimitations: ['Telemetry bounded by window'],
        recommendedSteps: ['Inspect shadow route']
      };

      service.getReconciliationInvestigation('rec_test_1', { windowHours: 24 }).subscribe(res => {
        expect(res.id).toBe('rec_test_1');
        expect(res.priority).toBe('HIGH');
        expect(res.confirmedVulnerability).toBe(false);
      });

      const req = httpTesting.expectOne(r =>
        r.url === `${environment.apiBaseUrl}/api/v1/security/reconciliation/rec_test_1` &&
        r.params.get('windowHours') === '24'
      );
      expect(req.request.method).toBe('GET');
      req.flush(mockInvestigation);
    });
  });

  describe('Phase 6.5: Endpoint Intelligence and Spec Evolution', () => {
    it('should query getEndpointIntelligence with windowHours', () => {
      const mockIntel = {
        endpointId: 'ep_123',
        httpMethod: 'GET',
        normalizedRoute: '/api/v1/customers',
        serviceBoundary: 'customer-service',
        stableHash: 'hash123',
        firstObservedAt: '2026-10-31T00:00:00Z',
        lastObservedAt: '2026-11-01T00:00:00Z',
        totalRequests: 50,
        distinctStatusCodes: [200, 404],
        statusDistribution: { '200': 48, '404': 2 },
        averageLatencyMs: 42.5,
        minLatencyMs: 10.0,
        maxLatencyMs: 120.0,
        specification: null,
        reconciliation: null,
        discrepancyPrioritization: null,
        relatedIncidents: [],
        inferredService: false,
        confirmedVulnerability: false,
        telemetryWindowHours: 24
      };

      service.getEndpointIntelligence('ep_123', { windowHours: 48 }).subscribe(res => {
        expect(res.endpointId).toBe('ep_123');
        expect(res.totalRequests).toBe(50);
        expect(res.confirmedVulnerability).toBe(false);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/discovery/endpoints/ep_123/intelligence?windowHours=48`);
      expect(req.request.method).toBe('GET');
      req.flush(mockIntel);
    });

    it('should query getEndpointObservationHistory with bucket params', () => {
      const mockHistory = {
        endpointId: 'ep_123',
        httpMethod: 'GET',
        normalizedRoute: '/api/v1/customers',
        serviceBoundary: 'customer-service',
        windowHours: 24,
        bucketIntervalMinutes: 60,
        totalRequestsInWindow: 10,
        retentionLimitHours: 720,
        windowStart: '2026-10-31T00:00:00Z',
        windowEnd: '2026-11-01T00:00:00Z',
        buckets: []
      };

      service.getEndpointObservationHistory('ep_123', { windowHours: 24, bucketMinutes: 60 }).subscribe(res => {
        expect(res.endpointId).toBe('ep_123');
        expect(res.bucketIntervalMinutes).toBe(60);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/discovery/endpoints/ep_123/history?windowHours=24&bucketMinutes=60`);
      expect(req.request.method).toBe('GET');
      req.flush(mockHistory);
    });

    it('should query getEndpointSecurityHistory', () => {
      const mockSec = {
        endpointId: 'ep_123',
        httpMethod: 'GET',
        normalizedRoute: '/api/v1/customers',
        windowHours: 24,
        totalAuthFailures: 2,
        totalAnomalies: 1,
        totalBlocked: 0,
        confirmedVulnerability: false,
        recentSecurityEvents: [],
        linkedIncidents: []
      };

      service.getEndpointSecurityHistory('ep_123', { windowHours: 24 }).subscribe(res => {
        expect(res.totalAuthFailures).toBe(2);
        expect(res.confirmedVulnerability).toBe(false);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/discovery/endpoints/ep_123/security?windowHours=24`);
      expect(req.request.method).toBe('GET');
      req.flush(mockSec);
    });

    it('should query getSpecificationRevisions', () => {
      service.getSpecificationRevisions('spec_uuid').subscribe(res => {
        expect(res.length).toBe(2);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/specs/spec_uuid/revisions`);
      expect(req.request.method).toBe('GET');
      req.flush([{ id: 'rev2', revisionNumber: 2 }, { id: 'rev1', revisionNumber: 1 }]);
    });

    it('should query compareSpecifications', () => {
      service.compareSpecifications('spec_1', 'spec_2').subscribe(res => {
        expect(res.addedCount).toBe(1);
        expect(res.removedCount).toBe(0);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/specs/compare?baseId=spec_1&targetId=spec_2`);
      expect(req.request.method).toBe('GET');
      req.flush({
        baseSpecId: 'spec_1',
        baseSpecName: 'Customer API',
        baseSpecVersion: '1.0.0',
        baseRevisionNumber: 1,
        targetSpecId: 'spec_2',
        targetSpecName: 'Customer API',
        targetSpecVersion: '1.1.0',
        targetRevisionNumber: 2,
        comparedAt: '2026-11-01T00:00:00Z',
        addedCount: 1,
        removedCount: 0,
        modifiedCount: 0,
        unchangedCount: 2,
        changes: []
      });
    });
  });

  describe('Posture Assessment API', () => {
    it('should query getPosturePage with filter parameters', () => {
      service.getPosturePage({
        page: 0,
        size: 15,
        service: 'customer-service',
        posture: 'ADEQUATE',
        windowHours: 48
      }).subscribe(res => {
        expect(res.totalElements).toBe(1);
        expect(res.content[0].endpointId).toBe('ep_1');
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/posture'));
      expect(req.request.method).toBe('GET');
      expect(req.request.params.get('page')).toBe('0');
      expect(req.request.params.get('size')).toBe('15');
      expect(req.request.params.get('service')).toBe('customer-service');
      expect(req.request.params.get('posture')).toBe('ADEQUATE');
      expect(req.request.params.get('windowHours')).toBe('48');
      req.flush({
        content: [{ endpointId: 'ep_1', httpMethod: 'GET', normalizedRoute: '/test' }],
        page: 0,
        size: 15,
        totalElements: 1,
        totalPages: 1,
        hasNext: false,
        hasPrevious: false,
        summary: { totalAssessedEndpoints: 1 }
      });
    });

    it('should query getEndpointPosture by ID', () => {
      service.getEndpointPosture('ep_123', { windowHours: 72 }).subscribe(res => {
        expect(res.endpointId).toBe('ep_123');
        expect(res.overallPosture).toBe('ADEQUATE');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/posture/ep_123?windowHours=72`);
      expect(req.request.method).toBe('GET');
      req.flush({
        endpointId: 'ep_123',
        overallPosture: 'ADEQUATE',
        evidenceCoveragePercentage: 66.7
      });
    });

    it('should query getPostureSummary', () => {
      service.getPostureSummary({ service: 'account-service', windowHours: 24 }).subscribe(res => {
        expect(res.totalAssessedEndpoints).toBe(5);
        expect(res.adequateCount).toBe(4);
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/posture/summary'));
      expect(req.request.method).toBe('GET');
      expect(req.request.params.get('service')).toBe('account-service');
      expect(req.request.params.get('windowHours')).toBe('24');
      req.flush({
        totalAssessedEndpoints: 5,
        adequateCount: 4,
        attentionRequiredCount: 1,
        insufficientEvidenceCount: 0,
        averageEvidenceCoveragePercentage: 75.0
      });
    });

    it('should query getComplianceReport with service filter', () => {
      service.getComplianceReport({ service: 'customer-service', windowHours: 24 }).subscribe(res => {
        expect(res.overallScorePercent).toBe(98.5);
        expect(res.certificationReadiness).toBe('AUDIT_READY');
        expect(res.frameworks.length).toBe(3);
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/posture/compliance-report'));
      expect(req.request.method).toBe('GET');
      expect(req.request.params.get('service')).toBe('customer-service');
      req.flush({
        reportId: 'audit-123',
        generatedAt: '2026-11-24T12:00:00Z',
        overallScorePercent: 98.5,
        certificationReadiness: 'AUDIT_READY',
        totalAssessedEndpoints: 10,
        frameworks: [
          { frameworkName: 'OWASP API Security Top 10', scorePercentage: 98.5, status: 'COMPLIANT' },
          { frameworkName: 'PCI-DSS', scorePercentage: 96.8, status: 'COMPLIANT' },
          { frameworkName: 'SOC 2 Type II', scorePercentage: 99.2, status: 'AUDIT_READY' }
        ],
        executiveSummary: 'All endpoints pass compliance controls',
        keyStrengths: [],
        recommendedRemediations: []
      });
    });

    it('should query exportPostureJson and exportPostureCsv', () => {
      service.exportPostureJson({ windowHours: 48 }).subscribe(res => {
        expect(res.exportId).toBe('exp-123');
        expect(res.totalEndpoints).toBe(2);
      });

      const req1 = httpTesting.expectOne(r => r.url.includes('/api/v1/security/posture/export') && r.params.get('format') === 'json');
      expect(req1.request.method).toBe('GET');
      req1.flush({
        exportId: 'exp-123',
        exportedAt: '2026-11-24T12:00:00Z',
        totalEndpoints: 2,
        summary: {},
        endpoints: []
      });

      service.exportPostureCsv({ windowHours: 48 }).subscribe(csv => {
        expect(csv).toContain('Endpoint ID');
      });

      const req2 = httpTesting.expectOne(r => r.url.includes('/api/v1/security/posture/export') && r.params.get('format') === 'csv');
      expect(req2.request.method).toBe('GET');
      req2.flush('"Endpoint ID","HTTP Method"\r\n"ep_1","GET"');
    });
  });

  describe('Sensitive Data Classification APIs', () => {
    it('should query getSensitiveDataInventory with filters', () => {
      service.getSensitiveDataInventory({
        page: 0,
        size: 10,
        service: 'customer-service',
        sensitivity: 'CONFIDENTIAL',
        manualReviewRequired: false,
        search: 'email'
      }).subscribe(res => {
        expect(res.totalElements).toBe(1);
        expect(res.endpoints.length).toBe(1);
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/classification/inventory'));
      expect(req.request.method).toBe('GET');
      expect(req.request.params.get('service')).toBe('customer-service');
      expect(req.request.params.get('sensitivity')).toBe('CONFIDENTIAL');
      expect(req.request.params.get('manualReviewRequired')).toBe('false');
      expect(req.request.params.get('search')).toBe('email');

      req.flush({
        endpoints: [{
          endpointId: 'ep_1',
          serviceBoundary: 'customer-service',
          httpMethod: 'GET',
          routeTemplate: '/api/v1/customers/{id}',
          highestSensitivity: 'CONFIDENTIAL',
          totalFields: 5,
          classifiedFieldsCount: 5,
          unclassifiedFieldsCount: 0,
          manualReviewRequiredCount: 0,
          fields: [],
          lastEvaluatedAt: '2026-11-10T12:00:00Z'
        }],
        page: 0,
        size: 10,
        totalElements: 1,
        totalPages: 1,
        first: true,
        last: true
      });
    });

    it('should query getSensitiveDataSummary', () => {
      service.getSensitiveDataSummary('account-service').subscribe(res => {
        expect(res.totalMonitoredEndpoints).toBe(5);
        expect(res.overallCoveragePercentage).toBe(100.0);
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/classification/summary'));
      expect(req.request.method).toBe('GET');
      expect(req.request.params.get('service')).toBe('account-service');

      req.flush({
        totalMonitoredEndpoints: 5,
        totalDiscoveredFields: 18,
        totalClassifiedFields: 18,
        totalUnclassifiedFields: 0,
        overallCoveragePercentage: 100.0,
        totalManualReviewRequired: 0,
        sensitivityBreakdown: { RESTRICTED: 0, CONFIDENTIAL: 10, INTERNAL: 5, PUBLIC: 3 },
        services: [],
        generatedAt: '2026-11-10T12:00:00Z'
      });
    });

    it('should query getEndpointClassificationDetails', () => {
      service.getEndpointClassificationDetails('ep_cust_view').subscribe(res => {
        expect(res.endpointId).toBe('ep_cust_view');
        expect(res.highestSensitivity).toBe('CONFIDENTIAL');
      });

      const req = httpTesting.expectOne(r => r.url.includes('/api/v1/security/classification/endpoints/ep_cust_view'));
      expect(req.request.method).toBe('GET');

      req.flush({
        endpointId: 'ep_cust_view',
        serviceBoundary: 'customer-service',
        httpMethod: 'GET',
        routeTemplate: '/api/v1/customers/{id}',
        highestSensitivity: 'CONFIDENTIAL',
        totalFields: 3,
        classifiedFieldsCount: 3,
        unclassifiedFieldsCount: 0,
        manualReviewRequiredCount: 0,
        fields: [],
        lastEvaluatedAt: '2026-11-10T12:00:00Z'
      });
    });

    it('should query getDataLeakageSummary', () => {
      service.getDataLeakageSummary().subscribe(res => {
        expect(res.totalLeakageIncidents).toBe(4);
        expect(res.confirmedBolaLeaks).toBe(1);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/leakage/summary`);
      expect(req.request.method).toBe('GET');
      req.flush({
        totalLeakageIncidents: 4,
        confirmedBolaLeaks: 1,
        deniedBolaAttempts: 2,
        sensitiveDataExposures: 1,
        excessiveDataExtractions: 0,
        dataExfiltrationCampaigns: 0,
        activeCampaigns: 0,
        byCategory: { BOLA_CONFIRMED_LEAK: 1, BOLA_ATTEMPT: 2, SENSITIVE_DATA_EXPOSURE: 1 },
        bySeverity: { CRITICAL: 1, HIGH: 3 },
        generatedAt: '2026-11-11T12:00:00Z'
      });
    });

    it('should query getDataLeakageIncidents with filters', () => {
      service.getDataLeakageIncidents({ category: 'BOLA_CONFIRMED_LEAK', page: 1, size: 25 }).subscribe(res => {
        expect(res.totalElements).toBe(1);
      });

      const req = httpTesting.expectOne(r =>
        r.url === `${environment.apiBaseUrl}/api/v1/security/leakage/incidents` &&
        r.params.get('category') === 'BOLA_CONFIRMED_LEAK' &&
        r.params.get('page') === '1' &&
        r.params.get('size') === '25'
      );
      expect(req.request.method).toBe('GET');
      req.flush({
        content: [],
        page: 1,
        size: 25,
        totalElements: 1,
        totalPages: 1,
        first: true,
        last: true
      });
    });

    it('should query getDataLeakageEvidence', () => {
      service.getDataLeakageEvidence('inc-100').subscribe(evidence => {
        expect(evidence.length).toBe(1);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/leakage/incidents/inc-100/evidence`);
      expect(req.request.method).toBe('GET');
      req.flush([{
        id: 'ev-1',
        incidentId: 'inc-100',
        evidenceType: 'TRIGGER_EVENT',
        category: 'BOLA_CONFIRMED_LEAK',
        severity: 'CRITICAL',
        confidenceScore: 0.95,
        description: 'BOLA leak detected',
        capturedAt: '2026-11-11T12:00:00Z',
        metadata: {}
      }]);
    });

    it('should query getDataLeakageRules', () => {
      service.getDataLeakageRules().subscribe(rules => {
        expect(rules.length).toBe(1);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/leakage/rules`);
      expect(req.request.method).toBe('GET');
      req.flush([
        { ruleId: 'RULE-BOLA-CONFIRMED-01', ruleName: 'BOLA Confirmed Leak', category: 'BOLA_CONFIRMED_LEAK', defaultSeverity: 'CRITICAL', description: '', windowSeconds: 60, threshold: 1, status: 'ACTIVE' }
      ]);
    });

    it('should query getComparativeBenchmark', () => {
      service.getComparativeBenchmark().subscribe(res => {
        expect(res.datasetSize).toBe(23);
        expect(res.contextualCorrelation.precision).toBe(1.0);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/leakage/evaluation/benchmark`);
      expect(req.request.method).toBe('GET');
      req.flush({
        datasetSize: 23,
        isolatedRules: { mode: 'ISOLATED_RULES', precision: 0.8333 },
        contextualCorrelation: { mode: 'CONTEXTUAL_CORRELATION', precision: 1.0 },
        robustnessFindings: [],
        generatedAt: '2026-11-12T12:00:00Z'
      });
    });

    it('should query getResearchEvaluationBenchmark', () => {
      service.getResearchEvaluationBenchmark().subscribe(res => {
        expect(res.totalScenarios).toBe(200);
        expect(res.datasetId).toBe('DS-AEGIS-RESEARCH-V1');
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/evaluation/benchmark`);
      expect(req.request.method).toBe('GET');
      req.flush({
        datasetId: 'DS-AEGIS-RESEARCH-V1',
        datasetVersion: '1.0.0',
        manifestHash: 'b8ba6bd4bb22d9eb',
        totalScenarios: 200,
        benignCount: 80,
        maliciousCount: 70,
        ambiguousCount: 30,
        incompleteCount: 20,
        isolatedScenarioMetrics: { mode: 'ISOLATED_RULES', f1Score: 0.5839 },
        contextualScenarioMetrics: { mode: 'CONTEXTUAL_CORRELATION', f1Score: 0.8696 },
        ablationResults: [],
        robustnessFindings: [],
        executedAt: '2026-11-21T14:35:00Z'
      });
    });

    it('should query getExtractionAnalytics', () => {
      service.getExtractionAnalytics().subscribe(res => {
        expect(res.totalExtractionIncidents).toBe(5);
        expect(res.rapidExtractionCount).toBe(2);
        expect(res.paginationExtractionCount).toBe(1);
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/leakage/extraction/analytics`);
      expect(req.request.method).toBe('GET');
      req.flush({
        totalExtractionIncidents: 5,
        rapidExtractionCount: 2,
        lowAndSlowExtractionCount: 1,
        distributedExtractionCount: 1,
        paginationExtractionCount: 1,
        multiResourceExtractionCount: 1,
        excessiveDataExposureCount: 2,
        highRiskFieldsExposedCount: 1,
        schemaDriftCount: 2,
        generatedAt: '2026-11-13T12:00:00Z'
      });
    });

    it('should query getCampaigns with filtering', () => {
      service.getCampaigns({ page: 0, size: 20, status: 'OPEN', minRisk: 65 }).subscribe(res => {
        expect(res.totalElements).toBe(1);
        expect(res.content[0].name).toBe('Exfil Campaign');
      });

      const req = httpTesting.expectOne(r =>
        r.url === `${environment.apiBaseUrl}/api/v1/security/campaigns` &&
        r.params.get('status') === 'OPEN' &&
        r.params.get('minRisk') === '65'
      );
      expect(req.request.method).toBe('GET');
      req.flush({
        content: [{ id: 'c-1', name: 'Exfil Campaign', status: 'OPEN', riskScore: 85 }],
        totalElements: 1,
        totalPages: 1,
        page: 0,
        size: 20
      });
    });

    it('should query getCampaignById, timeline, risk, evidence, history, and updateCampaignStatus', () => {
      service.getCampaignById('c-1').subscribe(c => expect(c.id).toBe('c-1'));
      const req1 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/campaigns/c-1`);
      expect(req1.request.method).toBe('GET');
      req1.flush({ id: 'c-1', name: 'Exfil Campaign' });

      service.getCampaignTimeline('c-1').subscribe(t => expect(t.length).toBe(1));
      const req2 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/campaigns/c-1/timeline`);
      expect(req2.request.method).toBe('GET');
      req2.flush([{ id: 'te-1', stage: 'RECONNAISSANCE' }]);

      service.getCampaignRisk('c-1').subscribe(r => expect(r.riskScore).toBe(90));
      const req3 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/campaigns/c-1/risk`);
      expect(req3.request.method).toBe('GET');
      req3.flush({ riskScore: 90, riskCategory: 'CRITICAL', severity: 'CRITICAL', scoreBreakdown: {}, keyRiskIndicators: [] });

      service.getCampaignEvidence('c-1').subscribe(e => expect(e.completeness).toBe('COMPLETE'));
      const req4 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/campaigns/c-1/evidence`);
      expect(req4.request.method).toBe('GET');
      req4.flush({ campaignId: 'c-1', incidentIds: [], evidenceUris: [], missingEvidenceReasons: [], completeness: 'COMPLETE' });

      service.getCampaignHistory('c-1').subscribe(h => expect(h.length).toBe(1));
      const req5 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/campaigns/c-1/history`);
      expect(req5.request.method).toBe('GET');
      req5.flush([{ id: 'h-1', fromStatus: 'OPEN', toStatus: 'INVESTIGATING' }]);

      service.updateCampaignStatus('c-1', { targetStatus: 'INVESTIGATING', transitionReason: 'Triaged' }).subscribe(u => expect(u.status).toBe('INVESTIGATING'));
      const req6 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/campaigns/c-1/status`);
      expect(req6.request.method).toBe('PATCH');
      req6.flush({ id: 'c-1', status: 'INVESTIGATING' });
    });
  });

  describe('Phase 8.4: Graph Threat Intelligence', () => {
    it('should query graph topology, syndicates, blast radius, and quarantine endpoint', () => {
      // 1. Topology
      service.getGraphTopology().subscribe(topo => {
        expect(topo.totalNodes).toBe(3);
        expect(topo.totalClusters).toBe(1);
      });
      const req1 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/graph/topology`);
      expect(req1.request.method).toBe('GET');
      req1.flush({
        nodes: [{ id: 'ip:1', nodeType: 'IP_ADDRESS', label: '1.1.1.1', riskScore: 80, centralityScore: 0.5 }],
        edges: [],
        clusters: [{ id: 'SYND-01', name: 'Ring 1', riskScore: 80, nodeIds: ['ip:1'], primaryThreatVector: 'BOLA' }],
        totalNodes: 3,
        totalEdges: 0,
        totalClusters: 1,
        analyzedAt: '2026-11-29T12:00:00Z'
      });

      // 2. Syndicates
      service.getSyndicates().subscribe(list => {
        expect(list.length).toBe(1);
        expect(list[0].id).toBe('SYND-01');
      });
      const req2 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/graph/syndicates`);
      expect(req2.request.method).toBe('GET');
      req2.flush([{ id: 'SYND-01', name: 'Ring 1', riskScore: 80, nodeIds: ['ip:1'], primaryThreatVector: 'BOLA' }]);

      // 3. Blast Radius
      service.getBlastRadius('ip:1', 3).subscribe(report => {
        expect(report.seedNodeId).toBe('ip:1');
        expect(report.totalReachableNodes).toBe(5);
      });
      const req3 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/graph/blast-radius/ip%3A1?maxDepth=3`);
      expect(req3.request.method).toBe('GET');
      req3.flush({
        seedNodeId: 'ip:1',
        totalReachableNodes: 5,
        reachableAccounts: ['ACC-1'],
        estimatedFinancialExposureUsd: 5000,
        estimatedFinancialExposureInr: 420000,
        compromisedEntities: [],
        maxHopDepth: 2,
        quarantineCandidateNodeIds: ['ip:1']
      });

      // 4. Quarantine
      service.quarantineSyndicate('SYND-01', { reason: 'Test Ban', banIps: true, revokeTokens: true }).subscribe();
      const req4 = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/graph/syndicates/SYND-01/quarantine`);
      expect(req4.request.method).toBe('POST');
      expect(req4.request.body.reason).toBe('Test Ban');
      req4.flush(null);
    });
  });

  describe('Error Handling', () => {
    it('should map RFC 7807 ProblemDetail from HTTP error', () => {
      service.getOverview(24).subscribe({
        next: () => fail('Should have failed with 403 ProblemDetail'),
        error: (err) => {
          expect(err.status).toBe(403);
          expect(err.title).toBe('Forbidden');
          expect(err.detail).toContain('Insufficient privileges');
        }
      });

      const req = httpTesting.expectOne(`${environment.apiBaseUrl}/api/v1/security/overview?windowHours=24`);
      req.flush(
        { title: 'Forbidden', status: 403, detail: 'Insufficient privileges: Requires SECURITY_ANALYST' },
        { status: 403, statusText: 'Forbidden' }
      );
    });
  });
});
