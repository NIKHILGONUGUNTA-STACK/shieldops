import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpErrorResponse, HttpParams } from '@angular/common/http';
import { Observable, catchError, throwError, map } from 'rxjs';
import { environment } from '../../../environments/environment';
import {
  SecurityOverview,
  SecurityEventResponse,
  SecurityEventPageResponse,
  IncidentResponse,
  IncidentPageResponse,
  EvidenceResponse,
  IncidentStatusHistoryResponse,
  IncidentStatusUpdateRequest,
  PolicyDecisionResponse,
  EventFilterParams,
  IncidentFilterParams,
  ProblemDetail,
  DiscoveredEndpointResponse,
  DiscoveredEndpointPageResponse,
  EndpointFilterParams,
  DeclaredOperationResponse,
  ApiSpecificationResponse,
  ApiSpecificationPageResponse,
  SpecificationFilterParams,
  ReconciliationCategory,
  ReconciliationItemResponse,
  ReconciliationSummaryResponse,
  ReconciliationPageResponse,
  ReconciliationFilterParams,
  ReconciliationInvestigationResponse,
  EndpointIntelligenceResponse,
  EndpointObservationHistoryResponse,
  EndpointSecurityHistoryResponse,
  SpecificationDiffResponse,
  EndpointPostureResponse,
  PostureSummaryResponse,
  PosturePageResponse,
  PostureFilterParams,
  ComplianceFrameworkAssessment,
  SecurityComplianceReportResponse,
  SecurityPostureExportResponse,
  SensitiveDataInventoryPageResponse,
  SensitiveDataInventorySummary,
  EndpointDataClassification,
  SensitiveDataFilterParams,
  DataLeakageSummaryResponse,
  DataLeakageRuleInfoResponse,
  DataLeakageFilterParams,
  ComparativeBenchmarkResponse,
  EvaluationBenchmarkResponse,
  ExtractionAnalyticsResponse,
  CampaignResponse,
  CampaignPageResponse,
  CampaignTimelineEvent,
  CampaignStatusHistory,
  CampaignRiskAssessment,
  CampaignEvidenceDetailsResponse,
  CampaignStatusUpdateRequest,
  SecurityPolicyResponse,
  AdaptivePolicyDecisionResponse,
  PolicyDecisionPageResponse,
  PolicyApprovalRequest,
  PolicyRejectionRequest,
  PolicyUpdateRequest,
  PolicyDecisionAction,
  PolicyAuditHistory,
  SimulationScenario,
  SimulationCampaignTemplate,
  SimulationRunConfig,
  SimulationRunResponse,
  SimulationReport,
  ObservedIpRecord,
  NetworkIntelligenceResponse,
  ObservedIdentityRecord,
  IdentityIntelligenceResponse,
  TenantActivityRecord,
  TenantActivityResponse,
  InfrastructureObservabilityResponse,
  WafBanRule,
  WafBanRequest,
  TokenRevocationRecord,
  TokenRevokeRequest,
  SubjectRevokeRequest,
  SoarTicket,
  CreateTicketRequest,
  AdaptiveChallengeSession,
  ChallengeMetrics,
  AdversaryCampaign,
  CandidatePolicy,
  PolicyVerificationResult,
  FederationNode,
  FederatedPolicyPayload,
  ConsensusVerificationResult,
  FederatedPolicyType,
  FederatedPolicyAction,
  GraphNode,
  GraphEdge,
  SyndicateCluster,
  BlastRadiusReport,
  SecurityGraphTopology,
  QuarantineClusterRequest,
  ValidationDecision,
  ValidationSummary,
  RateLimitPolicy,
  RateLimitDecision,
  RateLimitMetrics,
  MeshMtlsStatus,
  MeshAttestationResult,
  ChainVerificationResult,
  AuditLedgerSummary,
  KeyRotationStatus,
  PolicyControlStatus,
  PolicyRollbackResult
} from '../models/security.models';

@Injectable({
  providedIn: 'root'
})
export class SecurityApiService {
  private readonly http = inject(HttpClient);
  private readonly baseUrl = environment.apiBaseUrl;

  /**
   * GET /api/v1/security/overview?windowHours={windowHours}
   * Fetches database-aggregated metrics for the SOC dashboard.
   */
  getOverview(windowHours = 24): Observable<SecurityOverview> {
    const params = new HttpParams().set('windowHours', windowHours.toString());
    return this.http.get<any>(`${this.baseUrl}/api/v1/security/overview`, { params })
      .pipe(
        map(res => {
          const overview: SecurityOverview = {
            totalEvents24h: res?.totalEvents ?? res?.totalEvents24h ?? 0,
            totalAnomalies24h: res?.totalAnomalies ?? res?.totalAnomalies24h ?? 0,
            activeIncidentsCount: res?.openIncidents ?? res?.activeIncidentsCount ?? 0,
            incidentsBySeverity: res?.incidentsBySeverity || {},
            incidentsByCategory: res?.incidentsByCategory || {},
            recentIncidents: (res?.recentIncidents || []).map((inc: any) => ({
              ...inc,
              eventCount: inc.eventCount ?? 1
            })),
            topRulesTriggered: (res?.topTriggeredRules || res?.topRulesTriggered || []).map((r: any) => ({
              ruleId: r.ruleId,
              count: r.triggerCount ?? r.count ?? 0
            })),
            eventVolumeTrend: (res?.timeSeriesTrend || res?.eventVolumeTrend || []).map((b: any) => ({
              bucketTime: b.timestampBucket ?? b.bucketTime ?? '',
              eventCount: b.totalCount ?? b.eventCount ?? 0
            }))
          };
          return overview;
        }),
        catchError(this.handleError)
      );
  }

  /**
   * GET /api/v1/security/events
   * Searches security events with composite filtering and pagination.
   */
  getEvents(filterParams?: EventFilterParams): Observable<SecurityEventPageResponse> {
    let params = new HttpParams();

    if (filterParams) {
      if (filterParams.page !== undefined) params = params.set('page', filterParams.page.toString());
      if (filterParams.size !== undefined) params = params.set('size', filterParams.size.toString());
      if (filterParams.statusCode !== undefined) params = params.set('statusCode', filterParams.statusCode.toString());
      if (filterParams.httpMethod) params = params.set('httpMethod', filterParams.httpMethod);
      if (filterParams.customerId) params = params.set('customerId', filterParams.customerId);
      if (filterParams.sourceIp) params = params.set('sourceIp', filterParams.sourceIp);
      if (filterParams.anomalyFlags) params = params.set('anomalyFlags', filterParams.anomalyFlags);
      if (filterParams.resourceType) params = params.set('resourceType', filterParams.resourceType);
      if (filterParams.correlationId) params = params.set('correlationId', filterParams.correlationId);
      if (filterParams.simulationRunId) params = params.set('simulationRunId', filterParams.simulationRunId);
      if (filterParams.tenantId) params = params.set('tenantId', filterParams.tenantId);
      if (filterParams.from) params = params.set('from', filterParams.from);
      if (filterParams.to) params = params.set('to', filterParams.to);
    }

    return this.http.get<SecurityEventPageResponse>(`${this.baseUrl}/api/v1/security/events`, { params })
      .pipe(
        map(res => {
          const list = (res as any)?.content || res?.events || [];
          return {
            ...res,
            events: list,
            content: list
          } as SecurityEventPageResponse;
        }),
        catchError(this.handleError)
      );
  }

  /**
   * GET /api/v1/security/events/{id}
   * Retrieves single security event details.
   */
  getEventById(id: string): Observable<SecurityEventResponse> {
    return this.http.get<SecurityEventResponse>(`${this.baseUrl}/api/v1/security/events/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/events/correlation/{correlationId}
   * Retrieves all ordered security events sharing the specified correlation ID.
   */
  getEventsByCorrelationId(correlationId: string): Observable<SecurityEventResponse[]> {
    return this.http.get<SecurityEventResponse[]>(`${this.baseUrl}/api/v1/security/events/correlation/${encodeURIComponent(correlationId)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/incidents
   * Retrieves paginated, sorted, and filtered incident queue.
   */
  getIncidents(filterParams?: IncidentFilterParams): Observable<IncidentPageResponse> {
    let params = new HttpParams();

    if (filterParams) {
      if (filterParams.page !== undefined) params = params.set('page', filterParams.page.toString());
      if (filterParams.size !== undefined) params = params.set('size', filterParams.size.toString());
      if (filterParams.status) params = params.set('status', filterParams.status);
      if (filterParams.severity) params = params.set('severity', filterParams.severity);
      if (filterParams.threatCategory) params = params.set('threatCategory', filterParams.threatCategory);
      const sort = filterParams.sortBy || filterParams.sortField;
      if (sort) params = params.set('sortBy', sort);
      if (filterParams.sortDirection) params = params.set('sortDirection', filterParams.sortDirection.toUpperCase());
      if (filterParams.from) params = params.set('from', filterParams.from);
      if (filterParams.to) params = params.set('to', filterParams.to);
    }

    return this.http.get<IncidentPageResponse>(`${this.baseUrl}/api/v1/security/incidents`, { params })
      .pipe(
        map(res => {
          const list = res?.incidents || res?.content || [];
          return {
            ...res,
            incidents: list,
            content: list
          };
        }),
        catchError(this.handleError)
      );
  }

  /**
   * GET /api/v1/security/incidents/{id}
   * Retrieves single incident details.
   */
  getIncidentById(id: string): Observable<IncidentResponse> {
    return this.http.get<IncidentResponse>(`${this.baseUrl}/api/v1/security/incidents/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/incidents/{id}/evidence
   * Retrieves contextual correlation evidence for an incident.
   */
  getIncidentEvidence(id: string): Observable<EvidenceResponse[]> {
    return this.http.get<any[]>(`${this.baseUrl}/api/v1/security/incidents/${encodeURIComponent(id)}/evidence`)
      .pipe(
        map(list => (list || []).map(ev => ({
          ...ev,
          distinctResourcesCount: ev.distinctResourcesCount ?? ev.distinctResources ?? 0,
          distinctResources: ev.distinctResources ?? ev.distinctResourcesCount ?? 0
        }))),
        catchError(this.handleError)
      );
  }

  /**
   * GET /api/v1/security/incidents/{id}/history
   * Retrieves status lifecycle audit history for an incident.
   */
  getIncidentHistory(id: string): Observable<IncidentStatusHistoryResponse[]> {
    return this.http.get<IncidentStatusHistoryResponse[]>(`${this.baseUrl}/api/v1/security/incidents/${encodeURIComponent(id)}/history`)
      .pipe(catchError(this.handleError));
  }

  /**
   * PATCH /api/v1/security/incidents/{id}/status
   * Transitions incident lifecycle state with mandatory reason.
   */
  updateIncidentStatus(id: string, request: IncidentStatusUpdateRequest): Observable<IncidentResponse> {
    return this.http.patch<IncidentResponse>(
      `${this.baseUrl}/api/v1/security/incidents/${encodeURIComponent(id)}/status`,
      request
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/incidents/{id}/policy-decisions
   * Retrieves advisory policy decisions triggered for an incident.
   */
  getIncidentPolicyDecisions(id: string): Observable<PolicyDecisionResponse[]> {
    return this.http.get<PolicyDecisionResponse[]>(
      `${this.baseUrl}/api/v1/security/incidents/${encodeURIComponent(id)}/policy-decisions`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/policy-decisions
   * Retrieves recent global advisory policy decisions.
   */
  getRecentPolicyDecisions(page: number = 0, size: number = 50): Observable<PolicyDecisionResponse[]> {
    const params = new HttpParams()
      .set('page', page.toString())
      .set('size', size.toString());
    return this.http.get<PolicyDecisionResponse[]>(`${this.baseUrl}/api/v1/security/policy-decisions`, { params })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/discovery/endpoints
   * Retrieves discovered API endpoints with filtering and pagination.
   */
  getDiscoveredEndpoints(filterParams?: EndpointFilterParams): Observable<DiscoveredEndpointPageResponse> {
    let params = new HttpParams();

    if (filterParams) {
      if (filterParams.page !== undefined) params = params.set('page', filterParams.page.toString());
      if (filterParams.size !== undefined) params = params.set('size', filterParams.size.toString());
      if (filterParams.method) params = params.set('method', filterParams.method);
      if (filterParams.service) params = params.set('service', filterParams.service);
      if (filterParams.search) params = params.set('search', filterParams.search);
      if (filterParams.sortBy) params = params.set('sortBy', filterParams.sortBy);
      if (filterParams.sortDirection) params = params.set('sortDirection', filterParams.sortDirection);
    }

    return this.http.get<DiscoveredEndpointPageResponse>(`${this.baseUrl}/api/v1/security/discovery/endpoints`, { params })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/discovery/endpoints/{id}
   * Retrieves single discovered endpoint details.
   */
  getDiscoveredEndpointById(id: string): Observable<DiscoveredEndpointResponse> {
    return this.http.get<DiscoveredEndpointResponse>(`${this.baseUrl}/api/v1/security/discovery/endpoints/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * POST /api/v1/security/specs/upload
   * Uploads an OpenAPI 3.0.x / 3.1.x specification file (JSON or YAML).
   */
  uploadSpecification(file: File): Observable<ApiSpecificationResponse> {
    const formData = new FormData();
    formData.append('file', file, file.name);

    return this.http.post<ApiSpecificationResponse>(`${this.baseUrl}/api/v1/security/specs/upload`, formData)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/specs
   * Lists imported OpenAPI specifications with pagination, search, and filtering.
   */
  getSpecifications(filterParams?: SpecificationFilterParams): Observable<ApiSpecificationPageResponse> {
    let params = new HttpParams();

    if (filterParams) {
      if (filterParams.page !== undefined) params = params.set('page', filterParams.page.toString());
      if (filterParams.size !== undefined) params = params.set('size', filterParams.size.toString());
      if (filterParams.search) params = params.set('search', filterParams.search);
      if (filterParams.status) params = params.set('status', filterParams.status);
    }

    return this.http.get<ApiSpecificationPageResponse>(`${this.baseUrl}/api/v1/security/specs`, { params })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/specs/{id}
   * Retrieves single specification details including declared operations.
   */
  getSpecificationById(id: string): Observable<ApiSpecificationResponse> {
    return this.http.get<ApiSpecificationResponse>(`${this.baseUrl}/api/v1/security/specs/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/specs/{id}/operations
   * Retrieves declared operations of an imported specification.
   */
  getSpecificationOperations(id: string): Observable<DeclaredOperationResponse[]> {
    return this.http.get<DeclaredOperationResponse[]>(`${this.baseUrl}/api/v1/security/specs/${encodeURIComponent(id)}/operations`)
      .pipe(catchError(this.handleError));
  }

  /**
   * DELETE /api/v1/security/specs/{id}
   * Deletes an imported specification and cascaded operations.
   */
  deleteSpecification(id: string): Observable<void> {
    return this.http.delete<void>(`${this.baseUrl}/api/v1/security/specs/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/reconciliation
   * Reconciles declared OpenAPI contracts against passive wire telemetry.
   */
  getReconciliation(params: ReconciliationFilterParams = {}): Observable<ReconciliationPageResponse> {
    let httpParams = new HttpParams();
    if (params.page !== undefined) httpParams = httpParams.set('page', params.page.toString());
    if (params.size !== undefined) httpParams = httpParams.set('size', params.size.toString());
    if (params.specId) httpParams = httpParams.set('specId', params.specId);
    if (params.service) httpParams = httpParams.set('service', params.service);
    if (params.method) httpParams = httpParams.set('method', params.method);
    if (params.category) httpParams = httpParams.set('category', params.category);
    if (params.priority) httpParams = httpParams.set('priority', params.priority);
    if (params.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    if (params.from) httpParams = httpParams.set('from', params.from);
    if (params.to) httpParams = httpParams.set('to', params.to);
    if (params.search) httpParams = httpParams.set('search', params.search);
    if (params.sortBy) httpParams = httpParams.set('sortBy', params.sortBy);
    if (params.sortDirection) httpParams = httpParams.set('sortDirection', params.sortDirection);

    return this.http.get<ReconciliationPageResponse>(`${this.baseUrl}/api/v1/security/reconciliation`, { params: httpParams })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/reconciliation/{id}
   * Returns deep investigation details and evidence for a single reconciliation finding.
   */
  getReconciliationInvestigation(
    id: string,
    params: { specId?: string; windowHours?: number; from?: string; to?: string } = {}
  ): Observable<ReconciliationInvestigationResponse> {
    let httpParams = new HttpParams();
    if (params.specId) httpParams = httpParams.set('specId', params.specId);
    if (params.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    if (params.from) httpParams = httpParams.set('from', params.from);
    if (params.to) httpParams = httpParams.set('to', params.to);

    return this.http.get<ReconciliationInvestigationResponse>(`${this.baseUrl}/api/v1/security/reconciliation/${id}`, { params: httpParams })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/reconciliation/summary
   * Returns reconciliation coverage summary metrics.
   */
  getReconciliationSummary(params: { specId?: string; windowHours?: number; from?: string; to?: string } = {}): Observable<ReconciliationSummaryResponse> {
    let httpParams = new HttpParams();
    if (params.specId) httpParams = httpParams.set('specId', params.specId);
    if (params.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    if (params.from) httpParams = httpParams.set('from', params.from);
    if (params.to) httpParams = httpParams.set('to', params.to);

    return this.http.get<ReconciliationSummaryResponse>(`${this.baseUrl}/api/v1/security/reconciliation/summary`, { params: httpParams })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/discovery/endpoints/{id}/intelligence
   * Retrieves unified endpoint intelligence dossier.
   */
  getEndpointIntelligence(
    id: string,
    params: { windowHours?: number } = {}
  ): Observable<EndpointIntelligenceResponse> {
    let httpParams = new HttpParams();
    if (params.windowHours !== undefined) {
      httpParams = httpParams.set('windowHours', params.windowHours.toString());
    }
    return this.http.get<EndpointIntelligenceResponse>(
      `${this.baseUrl}/api/v1/security/discovery/endpoints/${encodeURIComponent(id)}/intelligence`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/discovery/endpoints/{id}/history
   * Retrieves continuous time-bucketed observation history.
   */
  getEndpointObservationHistory(
    id: string,
    params: { windowHours?: number; bucketMinutes?: number } = {}
  ): Observable<EndpointObservationHistoryResponse> {
    let httpParams = new HttpParams();
    if (params.windowHours !== undefined) {
      httpParams = httpParams.set('windowHours', params.windowHours.toString());
    }
    if (params.bucketMinutes !== undefined) {
      httpParams = httpParams.set('bucketMinutes', params.bucketMinutes.toString());
    }
    return this.http.get<EndpointObservationHistoryResponse>(
      `${this.baseUrl}/api/v1/security/discovery/endpoints/${encodeURIComponent(id)}/history`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/discovery/endpoints/{id}/security
   * Retrieves security event history and linked incidents for the endpoint.
   */
  getEndpointSecurityHistory(
    id: string,
    params: { windowHours?: number } = {}
  ): Observable<EndpointSecurityHistoryResponse> {
    let httpParams = new HttpParams();
    if (params.windowHours !== undefined) {
      httpParams = httpParams.set('windowHours', params.windowHours.toString());
    }
    return this.http.get<EndpointSecurityHistoryResponse>(
      `${this.baseUrl}/api/v1/security/discovery/endpoints/${encodeURIComponent(id)}/security`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/specs/{id}/revisions
   * Retrieves specification revision history by ID.
   */
  getSpecificationRevisions(id: string): Observable<ApiSpecificationResponse[]> {
    return this.http.get<ApiSpecificationResponse[]>(
      `${this.baseUrl}/api/v1/security/specs/${encodeURIComponent(id)}/revisions`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/specs/compare
   * Performs semantic diff comparison between base and target revisions.
   */
  compareSpecifications(baseId: string, targetId: string): Observable<SpecificationDiffResponse> {
    const params = new HttpParams()
      .set('baseId', baseId)
      .set('targetId', targetId);
    return this.http.get<SpecificationDiffResponse>(
      `${this.baseUrl}/api/v1/security/specs/compare`,
      { params }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/posture
   * Retrieves paginated security posture assessments across endpoints.
   */
  getPosturePage(params?: PostureFilterParams): Observable<PosturePageResponse> {
    let httpParams = new HttpParams();
    if (params) {
      if (params.page !== undefined) httpParams = httpParams.set('page', params.page.toString());
      if (params.size !== undefined) httpParams = httpParams.set('size', params.size.toString());
      if (params.service) httpParams = httpParams.set('service', params.service);
      if (params.posture) httpParams = httpParams.set('posture', params.posture);
      if (params.dimension) httpParams = httpParams.set('dimension', params.dimension);
      if (params.dimensionStatus) httpParams = httpParams.set('dimensionStatus', params.dimensionStatus);
      if (params.search) httpParams = httpParams.set('search', params.search);
      if (params.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    }
    return this.http.get<PosturePageResponse>(
      `${this.baseUrl}/api/v1/security/posture`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/posture/{id}
   * Retrieves full security posture assessment dossier for a specific endpoint.
   */
  getEndpointPosture(id: string, params?: { windowHours?: number }): Observable<EndpointPostureResponse> {
    let httpParams = new HttpParams();
    if (params?.windowHours !== undefined) {
      httpParams = httpParams.set('windowHours', params.windowHours.toString());
    }
    return this.http.get<EndpointPostureResponse>(
      `${this.baseUrl}/api/v1/security/posture/${id}`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/posture/summary
   * Retrieves high-level API security posture summary metrics across services.
   */
  getPostureSummary(params?: { service?: string; windowHours?: number }): Observable<PostureSummaryResponse> {
    let httpParams = new HttpParams();
    if (params?.service) httpParams = httpParams.set('service', params.service);
    if (params?.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    return this.http.get<PostureSummaryResponse>(
      `${this.baseUrl}/api/v1/security/posture/summary`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/posture/compliance-report
   * Retrieves executive compliance evaluation (OWASP API Top 10, PCI-DSS 4.0, SOC 2 Type II).
   */
  getComplianceReport(params?: { service?: string; windowHours?: number }): Observable<SecurityComplianceReportResponse> {
    let httpParams = new HttpParams();
    if (params?.service) httpParams = httpParams.set('service', params.service);
    if (params?.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    return this.http.get<SecurityComplianceReportResponse>(
      `${this.baseUrl}/api/v1/security/posture/compliance-report`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/posture/export?format=json
   * Retrieves full security posture assessment dossier as JSON.
   */
  exportPostureJson(params?: { service?: string; windowHours?: number }): Observable<SecurityPostureExportResponse> {
    let httpParams = new HttpParams().set('format', 'json');
    if (params?.service) httpParams = httpParams.set('service', params.service);
    if (params?.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    return this.http.get<SecurityPostureExportResponse>(
      `${this.baseUrl}/api/v1/security/posture/export`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/posture/export?format=csv
   * Retrieves full RFC-4180 CSV export for auditors and spreadsheet analysis.
   */
  exportPostureCsv(params?: { service?: string; windowHours?: number }): Observable<string> {
    let httpParams = new HttpParams().set('format', 'csv');
    if (params?.service) httpParams = httpParams.set('service', params.service);
    if (params?.windowHours !== undefined) httpParams = httpParams.set('windowHours', params.windowHours.toString());
    return this.http.get(`${this.baseUrl}/api/v1/security/posture/export`, {
      params: httpParams,
      responseType: 'text'
    }).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/classification/inventory
   * Retrieves paginated endpoint sensitive data classification inventory.
   */
  getSensitiveDataInventory(filterParams?: SensitiveDataFilterParams): Observable<SensitiveDataInventoryPageResponse> {
    let httpParams = new HttpParams();
    if (filterParams) {
      if (filterParams.page !== undefined) httpParams = httpParams.set('page', filterParams.page.toString());
      if (filterParams.size !== undefined) httpParams = httpParams.set('size', filterParams.size.toString());
      if (filterParams.service) httpParams = httpParams.set('service', filterParams.service);
      if (filterParams.sensitivity) httpParams = httpParams.set('sensitivity', filterParams.sensitivity);
      if (filterParams.manualReviewRequired !== undefined) {
        httpParams = httpParams.set('manualReviewRequired', filterParams.manualReviewRequired.toString());
      }
      if (filterParams.search) httpParams = httpParams.set('search', filterParams.search);
      if (filterParams.sortBy) httpParams = httpParams.set('sortBy', filterParams.sortBy);
      if (filterParams.sortDirection) httpParams = httpParams.set('sortDirection', filterParams.sortDirection);
    }
    return this.http.get<SensitiveDataInventoryPageResponse>(
      `${this.baseUrl}/api/v1/security/classification/inventory`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/classification/summary
   * Retrieves top-level sensitive data inventory summary across services.
   */
  getSensitiveDataSummary(service?: string): Observable<SensitiveDataInventorySummary> {
    let httpParams = new HttpParams();
    if (service) httpParams = httpParams.set('service', service);
    return this.http.get<any>(
      `${this.baseUrl}/api/v1/security/classification/summary`,
      { params: httpParams }
    ).pipe(
      map(res => ({
        ...res,
        totalDiscoveredFields: res?.totalFields ?? res?.totalDiscoveredFields ?? 0,
        sensitivityBreakdown: res?.countsBySensitivity ?? res?.sensitivityBreakdown ?? {},
        generatedAt: res?.evaluatedAt ?? res?.generatedAt ?? ''
      })),
      catchError(this.handleError)
    );
  }

  /**
   * GET /api/v1/security/classification/endpoints/{id}
   * Retrieves single endpoint classification dossier with all field mappings.
   */
  getEndpointClassificationDetails(id: string): Observable<EndpointDataClassification> {
    return this.http.get<EndpointDataClassification>(
      `${this.baseUrl}/api/v1/security/classification/endpoints/${encodeURIComponent(id)}`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/leakage/summary
   * Retrieves summary metrics on data leakage, BOLA, and exfiltration incidents.
   */
  getDataLeakageSummary(): Observable<DataLeakageSummaryResponse> {
    return this.http.get<DataLeakageSummaryResponse>(
      `${this.baseUrl}/api/v1/security/leakage/summary`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/leakage/incidents
   * Retrieves paginated data leakage detection incidents.
   */
  getDataLeakageIncidents(filterParams?: DataLeakageFilterParams): Observable<IncidentPageResponse> {
    let httpParams = new HttpParams();
    if (filterParams) {
      if (filterParams.page !== undefined) httpParams = httpParams.set('page', filterParams.page.toString());
      if (filterParams.size !== undefined) httpParams = httpParams.set('size', filterParams.size.toString());
      if (filterParams.category) httpParams = httpParams.set('category', filterParams.category);
      if (filterParams.severity) httpParams = httpParams.set('severity', filterParams.severity);
      if (filterParams.status) httpParams = httpParams.set('status', filterParams.status);
      if (filterParams.search) httpParams = httpParams.set('search', filterParams.search);
    }
    return this.http.get<IncidentPageResponse>(
      `${this.baseUrl}/api/v1/security/leakage/incidents`,
      { params: httpParams }
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/leakage/incidents/{id}/evidence
   * Retrieves full forensic evidence chain for a specific leakage incident.
   */
  getDataLeakageEvidence(id: string): Observable<EvidenceResponse[]> {
    return this.http.get<EvidenceResponse[]>(
      `${this.baseUrl}/api/v1/security/leakage/incidents/${encodeURIComponent(id)}/evidence`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/leakage/rules
   * Retrieves all data leakage and BOLA detection rules metadata.
   */
  getDataLeakageRules(): Observable<DataLeakageRuleInfoResponse[]> {
    return this.http.get<DataLeakageRuleInfoResponse[]>(
      `${this.baseUrl}/api/v1/security/leakage/rules`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/leakage/evaluation/benchmark
   * Retrieves comparative evaluation and adversarial robustness research metrics.
   */
  getComparativeBenchmark(): Observable<ComparativeBenchmarkResponse> {
    return this.http.get<ComparativeBenchmarkResponse>(
      `${this.baseUrl}/api/v1/security/leakage/evaluation/benchmark`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/evaluation/benchmark
   * Phase 7.3.6: Retrieves the comprehensive 200-scenario research evaluation benchmark.
   */
  getResearchEvaluationBenchmark(): Observable<EvaluationBenchmarkResponse> {
    return this.http.get<EvaluationBenchmarkResponse>(
      `${this.baseUrl}/api/v1/security/evaluation/benchmark`
    ).pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/leakage/extraction/analytics
   * Retrieves analytics on excessive data exposure and advanced bulk extraction vectors.
   */
  getExtractionAnalytics(): Observable<ExtractionAnalyticsResponse> {
    return this.http.get<ExtractionAnalyticsResponse>(
      `${this.baseUrl}/api/v1/security/leakage/extraction/analytics`
    ).pipe(catchError(this.handleError));
  }

  // ============================================================================
  // Phase 7.2.4.5 — Multi-Stage Exfiltration Campaign APIs
  // ============================================================================

  /**
   * GET /api/v1/security/campaigns
   * Retrieves paginated exfiltration campaigns with optional filtering.
   */
  getCampaigns(params?: {
    page?: number;
    size?: number;
    status?: string;
    minRisk?: number;
  }): Observable<CampaignPageResponse> {
    let httpParams = new HttpParams();
    if (params?.page !== undefined) httpParams = httpParams.set('page', params.page.toString());
    if (params?.size !== undefined) httpParams = httpParams.set('size', params.size.toString());
    if (params?.status) httpParams = httpParams.set('status', params.status);
    if (params?.minRisk !== undefined) httpParams = httpParams.set('minRisk', params.minRisk.toString());

    return this.http.get<CampaignPageResponse>(`${this.baseUrl}/api/v1/security/campaigns`, {
      params: httpParams
    }).pipe(
      map(res => {
        const list = (res as any)?.campaigns || res?.content || [];
        return {
          ...res,
          campaigns: list,
          content: list
        } as CampaignPageResponse;
      }),
      catchError(this.handleError)
    );
  }

  /**
   * GET /api/v1/security/evidence
   * Retrieves paginated detection evidence across all incidents.
   */
  getAllEvidence(params?: { page?: number; size?: number }): Observable<EvidenceResponse[]> {
    let httpParams = new HttpParams();
    if (params?.page !== undefined) httpParams = httpParams.set('page', params.page.toString());
    if (params?.size !== undefined) httpParams = httpParams.set('size', params.size.toString());

    return this.http.get<EvidenceResponse[]>(`${this.baseUrl}/api/v1/security/evidence`, { params: httpParams })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/campaigns/{id}
   * Retrieves single campaign by ID.
   */
  getCampaignById(id: string): Observable<CampaignResponse> {
    return this.http.get<CampaignResponse>(`${this.baseUrl}/api/v1/security/campaigns/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/campaigns/{id}/timeline
   * Retrieves ordered kill-chain attack timeline for a campaign.
   */
  getCampaignTimeline(id: string): Observable<CampaignTimelineEvent[]> {
    return this.http.get<CampaignTimelineEvent[]>(`${this.baseUrl}/api/v1/security/campaigns/${encodeURIComponent(id)}/timeline`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/campaigns/{id}/evidence
   * Retrieves evidence completeness, correlated incident IDs and raw telemetry evidence references.
   */
  getCampaignEvidence(id: string): Observable<CampaignEvidenceDetailsResponse> {
    return this.http.get<CampaignEvidenceDetailsResponse>(`${this.baseUrl}/api/v1/security/campaigns/${encodeURIComponent(id)}/evidence`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/campaigns/{id}/history
   * Retrieves immutable audit trail of status lifecycle transitions.
   */
  getCampaignHistory(id: string): Observable<CampaignStatusHistory[]> {
    return this.http.get<CampaignStatusHistory[]>(`${this.baseUrl}/api/v1/security/campaigns/${encodeURIComponent(id)}/history`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/campaigns/{id}/risk
   * Retrieves deterministic risk assessment and key risk indicators.
   */
  getCampaignRisk(id: string): Observable<CampaignRiskAssessment> {
    return this.http.get<CampaignRiskAssessment>(`${this.baseUrl}/api/v1/security/campaigns/${encodeURIComponent(id)}/risk`)
      .pipe(catchError(this.handleError));
  }

  /**
   * PATCH /api/v1/security/campaigns/{id}/status
   * Transitions campaign lifecycle status with mandatory analyst reason audit log.
   */
  updateCampaignStatus(id: string, req: CampaignStatusUpdateRequest): Observable<CampaignResponse> {
    return this.http.patch<CampaignResponse>(`${this.baseUrl}/api/v1/security/campaigns/${encodeURIComponent(id)}/status`, req)
      .pipe(catchError(this.handleError));
  }

  // ==========================================
  // Phase 7.2.4.6: Adaptive Security Response & Policy Decision Engine
  // ==========================================

  /**
   * GET /api/v1/security/policies
   * Retrieves all active security policies.
   */
  getSecurityPolicies(): Observable<SecurityPolicyResponse[]> {
    return this.http.get<SecurityPolicyResponse[]>(`${this.baseUrl}/api/v1/security/policies`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/policies/{id}
   */
  getSecurityPolicyById(id: string): Observable<SecurityPolicyResponse> {
    return this.http.get<SecurityPolicyResponse>(`${this.baseUrl}/api/v1/security/policies/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * PUT /api/v1/security/policies/{id}
   */
  updateSecurityPolicy(id: string, req: PolicyUpdateRequest): Observable<SecurityPolicyResponse> {
    return this.http.put<SecurityPolicyResponse>(`${this.baseUrl}/api/v1/security/policies/${encodeURIComponent(id)}`, req)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/policies/{id}/history
   */
  getSecurityPolicyAuditHistory(id: string): Observable<PolicyAuditHistory[]> {
    return this.http.get<PolicyAuditHistory[]>(`${this.baseUrl}/api/v1/security/policies/${encodeURIComponent(id)}/history`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/adaptive-decisions
   */
  getAdaptiveDecisions(page: number = 0, size: number = 20, status?: string, category?: string, search?: string): Observable<PolicyDecisionPageResponse> {
    let params = new HttpParams()
      .set('page', page.toString())
      .set('size', size.toString());
    if (status) params = params.set('status', status);
    if (category) params = params.set('category', category);
    if (search) params = params.set('search', search);

    return this.http.get<PolicyDecisionPageResponse>(`${this.baseUrl}/api/v1/security/adaptive-decisions`, { params })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/adaptive-decisions/{id}
   */
  getAdaptiveDecisionById(id: string): Observable<AdaptivePolicyDecisionResponse> {
    return this.http.get<AdaptivePolicyDecisionResponse>(`${this.baseUrl}/api/v1/security/adaptive-decisions/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/adaptive-decisions/{id}/actions
   */
  getAdaptiveDecisionActions(id: string): Observable<PolicyDecisionAction[]> {
    return this.http.get<PolicyDecisionAction[]>(`${this.baseUrl}/api/v1/security/adaptive-decisions/${encodeURIComponent(id)}/actions`)
      .pipe(catchError(this.handleError));
  }

  /**
   * POST /api/v1/security/adaptive-decisions/{id}/approve
   */
  approveAdaptiveDecision(id: string, req: PolicyApprovalRequest): Observable<AdaptivePolicyDecisionResponse> {
    return this.http.post<AdaptivePolicyDecisionResponse>(`${this.baseUrl}/api/v1/security/adaptive-decisions/${encodeURIComponent(id)}/approve`, req)
      .pipe(catchError(this.handleError));
  }

  /**
   * POST /api/v1/security/adaptive-decisions/{id}/reject
   */
  rejectAdaptiveDecision(id: string, req: PolicyRejectionRequest): Observable<AdaptivePolicyDecisionResponse> {
    return this.http.post<AdaptivePolicyDecisionResponse>(`${this.baseUrl}/api/v1/security/adaptive-decisions/${encodeURIComponent(id)}/reject`, req)
      .pipe(catchError(this.handleError));
  }

  /**
   * POST /api/v1/security/adaptive-decisions/evaluate/incident/{incidentId}
   */
  evaluateIncidentPolicy(incidentId: string): Observable<AdaptivePolicyDecisionResponse> {
    return this.http.post<AdaptivePolicyDecisionResponse>(`${this.baseUrl}/api/v1/security/adaptive-decisions/evaluate/incident/${encodeURIComponent(incidentId)}`, {})
      .pipe(catchError(this.handleError));
  }

  /**
   * POST /api/v1/security/adaptive-decisions/evaluate/campaign/{campaignId}
   */
  evaluateCampaignPolicy(campaignId: string): Observable<AdaptivePolicyDecisionResponse> {
    return this.http.post<AdaptivePolicyDecisionResponse>(`${this.baseUrl}/api/v1/security/adaptive-decisions/evaluate/campaign/${encodeURIComponent(campaignId)}`, {})
      .pipe(catchError(this.handleError));
  }

  // =========================================================================
  // Simulation & Campaign Orchestration API (Phase 7.3.1)
  // =========================================================================

  getSimulationScenarios(): Observable<SimulationScenario[]> {
    return this.http.get<SimulationScenario[]>(`${this.baseUrl}/api/v1/simulation/scenarios`)
      .pipe(catchError(this.handleError));
  }

  getSimulationScenario(id: string): Observable<SimulationScenario> {
    return this.http.get<SimulationScenario>(`${this.baseUrl}/api/v1/simulation/scenarios/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  getSimulationTemplates(): Observable<SimulationCampaignTemplate[]> {
    return this.http.get<SimulationCampaignTemplate[]>(`${this.baseUrl}/api/v1/simulation/templates`)
      .pipe(catchError(this.handleError));
  }

  getSimulationTemplate(id: string): Observable<SimulationCampaignTemplate> {
    return this.http.get<SimulationCampaignTemplate>(`${this.baseUrl}/api/v1/simulation/templates/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  startSimulationRun(config?: SimulationRunConfig): Observable<SimulationRunResponse> {
    return this.http.post<SimulationRunResponse>(`${this.baseUrl}/api/v1/simulation/runs`, config || {})
      .pipe(catchError(this.handleError));
  }

  pauseSimulationRun(runId: string): Observable<SimulationRunResponse> {
    return this.http.post<SimulationRunResponse>(`${this.baseUrl}/api/v1/simulation/runs/${encodeURIComponent(runId)}/pause`, {})
      .pipe(catchError(this.handleError));
  }

  resumeSimulationRun(runId: string): Observable<SimulationRunResponse> {
    return this.http.post<SimulationRunResponse>(`${this.baseUrl}/api/v1/simulation/runs/${encodeURIComponent(runId)}/resume`, {})
      .pipe(catchError(this.handleError));
  }

  stopSimulationRun(runId: string): Observable<SimulationRunResponse> {
    return this.http.post<SimulationRunResponse>(`${this.baseUrl}/api/v1/simulation/runs/${encodeURIComponent(runId)}/stop`, {})
      .pipe(catchError(this.handleError));
  }

  getSimulationRun(runId: string): Observable<SimulationRunResponse> {
    return this.http.get<SimulationRunResponse>(`${this.baseUrl}/api/v1/simulation/runs/${encodeURIComponent(runId)}`)
      .pipe(catchError(this.handleError));
  }

  getSimulationRuns(): Observable<SimulationRunResponse[]> {
    return this.http.get<SimulationRunResponse[]>(`${this.baseUrl}/api/v1/simulation/runs`)
      .pipe(catchError(this.handleError));
  }

  getSimulationReport(runId: string): Observable<SimulationReport> {
    return this.http.get<SimulationReport>(`${this.baseUrl}/api/v1/simulation/runs/${encodeURIComponent(runId)}/report`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/soc/network-intelligence
   * Aggregates observed IP addresses, traffic statistics, error rates and local reputation.
   */
  getNetworkIntelligence(windowHours?: number, limit?: number): Observable<NetworkIntelligenceResponse> {
    let params = new HttpParams();
    if (windowHours !== undefined) params = params.set('windowHours', windowHours.toString());
    if (limit !== undefined) params = params.set('limit', limit.toString());
    return this.http.get<NetworkIntelligenceResponse>(`${this.baseUrl}/api/v1/soc/network-intelligence`, { params })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/soc/identity-intelligence
   * Aggregates observed identity subjects, customer bindings, role associations, and risk categorization.
   */
  getIdentityIntelligence(windowHours?: number, limit?: number): Observable<IdentityIntelligenceResponse> {
    let params = new HttpParams();
    if (windowHours !== undefined) params = params.set('windowHours', windowHours.toString());
    if (limit !== undefined) params = params.set('limit', limit.toString());
    return this.http.get<IdentityIntelligenceResponse>(`${this.baseUrl}/api/v1/soc/identity-intelligence`, { params })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/soc/tenant-activity
   * Aggregates tenant-level telemetry partition volumes, active identities, and error rates.
   */
  getTenantActivity(windowHours?: number, limit?: number): Observable<TenantActivityResponse> {
    let params = new HttpParams();
    if (windowHours !== undefined) params = params.set('windowHours', windowHours.toString());
    if (limit !== undefined) params = params.set('limit', limit.toString());
    return this.http.get<TenantActivityResponse>(`${this.baseUrl}/api/v1/soc/tenant-activity`, { params })
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/soc/infrastructure-observability
   * Gathers live operational telemetry for JVM, PostgreSQL pool, Redis Streams, and ingestion pipeline.
   */
  getInfrastructureObservability(): Observable<InfrastructureObservabilityResponse> {
    return this.http.get<InfrastructureObservabilityResponse>(`${this.baseUrl}/api/v1/soc/infrastructure-observability`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /actuator/health
   * Retrieves live platform tier health status.
   */
  getSystemHealth(): Observable<{ status: string; groups?: string[] }> {
    return this.http.get<{ status: string; groups?: string[] }>(`${this.baseUrl}/actuator/health`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/workflow/rules
   */
  getWorkflowRules(): Observable<any[]> {
    return this.http.get<any[]>(`${this.baseUrl}/api/v1/security/workflow/rules`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/workflow/sessions/:sessionId
   */
  getWorkflowSessionSteps(sessionId: string): Observable<string[]> {
    return this.http.get<string[]>(`${this.baseUrl}/api/v1/security/workflow/sessions/${encodeURIComponent(sessionId)}`)
      .pipe(catchError(this.handleError));
  }

  /**
   * POST /api/v1/security/workflow/verify
   */
  verifyWorkflowTransition(req: { sessionId: string; method: string; path: string; roles?: string[] }): Observable<any> {
    return this.http.post<any>(`${this.baseUrl}/api/v1/security/workflow/verify`, req)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/workflow/outliers/stats
   */
  getOutlierStats(): Observable<Record<string, Record<string, any>>> {
    return this.http.get<Record<string, Record<string, any>>>(`${this.baseUrl}/api/v1/security/workflow/outliers/stats`)
      .pipe(catchError(this.handleError));
  }

  // ==========================================================================
  // Phase 8.1 — Autonomous SOAR & Closed-Loop Threat Mitigation
  // ==========================================================================

  getWafRules(): Observable<WafBanRule[]> {
    return this.http.get<WafBanRule[]>(`${this.baseUrl}/api/v1/security/soar/waf/rules`)
      .pipe(catchError(this.handleError));
  }

  addWafBan(req: WafBanRequest): Observable<WafBanRule> {
    return this.http.post<WafBanRule>(`${this.baseUrl}/api/v1/security/soar/waf/ban`, req)
      .pipe(catchError(this.handleError));
  }

  deleteWafBan(id: string): Observable<void> {
    return this.http.delete<void>(`${this.baseUrl}/api/v1/security/soar/waf/ban/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  getCloudflareWafExport(): Observable<any> {
    return this.http.get<any>(`${this.baseUrl}/api/v1/security/soar/waf/export/cloudflare`)
      .pipe(catchError(this.handleError));
  }

  getAwsWafExport(): Observable<any> {
    return this.http.get<any>(`${this.baseUrl}/api/v1/security/soar/waf/export/aws`)
      .pipe(catchError(this.handleError));
  }

  getIptablesExport(): Observable<string[]> {
    return this.http.get<string[]>(`${this.baseUrl}/api/v1/security/soar/waf/export/iptables`)
      .pipe(catchError(this.handleError));
  }

  getRevokedTokens(): Observable<TokenRevocationRecord[]> {
    return this.http.get<TokenRevocationRecord[]>(`${this.baseUrl}/api/v1/security/soar/tokens/revoked`)
      .pipe(catchError(this.handleError));
  }

  revokeToken(req: TokenRevokeRequest): Observable<TokenRevocationRecord> {
    return this.http.post<TokenRevocationRecord>(`${this.baseUrl}/api/v1/security/soar/tokens/revoke`, req)
      .pipe(catchError(this.handleError));
  }

  revokeSubject(req: SubjectRevokeRequest): Observable<void> {
    return this.http.post<void>(`${this.baseUrl}/api/v1/security/soar/tokens/revoke-subject`, req)
      .pipe(catchError(this.handleError));
  }

  getSoarTickets(): Observable<SoarTicket[]> {
    return this.http.get<SoarTicket[]>(`${this.baseUrl}/api/v1/security/soar/tickets`)
      .pipe(catchError(this.handleError));
  }

  createSoarTicket(req: CreateTicketRequest): Observable<SoarTicket> {
    return this.http.post<SoarTicket>(`${this.baseUrl}/api/v1/security/soar/tickets`, req)
      .pipe(catchError(this.handleError));
  }

  issueChallenge(req: { sessionId: string; reason?: string; threatRisk?: number }): Observable<AdaptiveChallengeSession> {
    return this.http.post<AdaptiveChallengeSession>(`${this.baseUrl}/api/v1/security/soar/challenge/issue`, req)
      .pipe(catchError(this.handleError));
  }

  verifyChallenge(req: { sessionId: string; responseToken: string }): Observable<any> {
    return this.http.post<any>(`${this.baseUrl}/api/v1/security/soar/challenge/verify`, req)
      .pipe(catchError(this.handleError));
  }

  getChallengeStatus(sessionId: string): Observable<any> {
    return this.http.get<any>(`${this.baseUrl}/api/v1/security/soar/challenge/status/${encodeURIComponent(sessionId)}`)
      .pipe(catchError(this.handleError));
  }

  getChallengeMetrics(): Observable<ChallengeMetrics> {
    return this.http.get<ChallengeMetrics>(`${this.baseUrl}/api/v1/security/soar/challenge/metrics`)
      .pipe(catchError(this.handleError));
  }

  // ==========================================================================
  // Phase 8.2 — Automated AI Adversary & Self-Healing Policy Synthesizer
  // ==========================================================================

  getAdversaryCampaigns(): Observable<AdversaryCampaign[]> {
    return this.http.get<AdversaryCampaign[]>(`${this.baseUrl}/api/v1/security/adversary/campaigns`)
      .pipe(catchError(this.handleError));
  }

  getAdversaryCampaign(id: string): Observable<AdversaryCampaign> {
    return this.http.get<AdversaryCampaign>(`${this.baseUrl}/api/v1/security/adversary/campaigns/${encodeURIComponent(id)}`)
      .pipe(catchError(this.handleError));
  }

  runAdversaryCampaign(req: { name?: string; targetEndpoint: string; strategy?: string; probeCount?: number }): Observable<AdversaryCampaign> {
    return this.http.post<AdversaryCampaign>(`${this.baseUrl}/api/v1/security/adversary/campaigns/run`, req)
      .pipe(catchError(this.handleError));
  }

  getCandidatePolicies(): Observable<CandidatePolicy[]> {
    return this.http.get<CandidatePolicy[]>(`${this.baseUrl}/api/v1/security/adversary/synthesizer/candidates`)
      .pipe(catchError(this.handleError));
  }

  synthesizePolicy(campaignId: string): Observable<CandidatePolicy> {
    return this.http.post<CandidatePolicy>(`${this.baseUrl}/api/v1/security/adversary/synthesizer/synthesize`, { campaignId })
      .pipe(catchError(this.handleError));
  }

  evaluateShadowFpr(candidateId: string, shadowBatchSize = 25): Observable<CandidatePolicy> {
    return this.http.post<CandidatePolicy>(`${this.baseUrl}/api/v1/security/adversary/synthesizer/evaluate/${encodeURIComponent(candidateId)}`, { shadowBatchSize })
      .pipe(catchError(this.handleError));
  }

  verifyCandidatePolicy(candidateId: string): Observable<PolicyVerificationResult> {
    return this.http.post<PolicyVerificationResult>(`${this.baseUrl}/api/v1/security/adversary/synthesizer/verify/${encodeURIComponent(candidateId)}`, {})
      .pipe(catchError(this.handleError));
  }

  promoteCandidatePolicy(candidateId: string): Observable<CandidatePolicy> {
    return this.http.post<CandidatePolicy>(`${this.baseUrl}/api/v1/security/adversary/synthesizer/promote/${encodeURIComponent(candidateId)}`, {})
      .pipe(catchError(this.handleError));
  }

  // --------------------------------------------------------------------------
  // Phase 8.3 — Multi-Region Federated Consensus APIs
  // --------------------------------------------------------------------------

  getFederationNodes(): Observable<FederationNode[]> {
    return this.http.get<FederationNode[]>(`${this.baseUrl}/api/v1/security/federation/nodes`)
      .pipe(catchError(this.handleError));
  }

  getFederationConsensus(): Observable<ConsensusVerificationResult> {
    return this.http.get<ConsensusVerificationResult>(`${this.baseUrl}/api/v1/security/federation/consensus`)
      .pipe(catchError(this.handleError));
  }

  reconcileFederationCluster(): Observable<ConsensusVerificationResult> {
    return this.http.post<ConsensusVerificationResult>(`${this.baseUrl}/api/v1/security/federation/reconcile`, {})
      .pipe(catchError(this.handleError));
  }

  getFederatedPolicies(): Observable<FederatedPolicyPayload[]> {
    return this.http.get<FederatedPolicyPayload[]>(`${this.baseUrl}/api/v1/security/federation/policies`)
      .pipe(catchError(this.handleError));
  }

  broadcastFederatedPolicy(req: { type: FederatedPolicyType; action: FederatedPolicyAction; payloadJson: string }): Observable<FederatedPolicyPayload> {
    return this.http.post<FederatedPolicyPayload>(`${this.baseUrl}/api/v1/security/federation/broadcast`, req)
      .pipe(catchError(this.handleError));
  }

  // ============================================================================
  // Phase 8.4: Real-Time Graph Threat Intelligence & Syndicate Detection
  // ============================================================================

  /**
   * GET /api/v1/security/graph/topology
   * Retrieves real-time security graph nodes, edges, and clusters.
   */
  getGraphTopology(): Observable<SecurityGraphTopology> {
    return this.http.get<SecurityGraphTopology>(`${this.baseUrl}/api/v1/security/graph/topology`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/graph/syndicates
   * Retrieves all detected syndicate fraud rings and coordinated attack clusters.
   */
  getSyndicates(): Observable<SyndicateCluster[]> {
    return this.http.get<SyndicateCluster[]>(`${this.baseUrl}/api/v1/security/graph/syndicates`)
      .pipe(catchError(this.handleError));
  }

  /**
   * GET /api/v1/security/graph/blast-radius/{nodeId}
   * Computes reachability, compromised entities, and financial exposure starting from seed node.
   */
  getBlastRadius(nodeId: string, maxDepth = 3): Observable<BlastRadiusReport> {
    const params = new HttpParams().set('maxDepth', maxDepth.toString());
    return this.http.get<BlastRadiusReport>(
      `${this.baseUrl}/api/v1/security/graph/blast-radius/${encodeURIComponent(nodeId)}`,
      { params }
    ).pipe(catchError(this.handleError));
  }

  /**
   * POST /api/v1/security/graph/syndicates/{clusterId}/quarantine
   * Dispatches autonomous SOAR containment (WAF IP ban + token revocation) for all syndicate members.
   */
  quarantineSyndicate(clusterId: string, req?: QuarantineClusterRequest): Observable<void> {
    const payload = req || { reason: 'Quarantined via Aegis Threat Graph Intelligence', banIps: true, revokeTokens: true };
    return this.http.post<void>(
      `${this.baseUrl}/api/v1/security/graph/syndicates/${encodeURIComponent(clusterId)}/quarantine`,
      payload
    ).pipe(catchError(this.handleError));
  }

  // --------------------------------------------------------------------------
  // Phase 9.2 — Inline Schema Validation & SSRF Defense APIs
  // --------------------------------------------------------------------------

  getValidationSummary(): Observable<ValidationSummary> {
    return this.http.get<ValidationSummary>(`${this.baseUrl}/api/v1/security/validation/summary`)
      .pipe(catchError(this.handleError));
  }

  testSsrfUrl(url: string): Observable<ValidationDecision> {
    return this.http.post<ValidationDecision>(`${this.baseUrl}/api/v1/security/validation/test-url`, { url })
      .pipe(catchError(this.handleError));
  }

  testValidationPayload(path: string, body: string): Observable<ValidationDecision> {
    return this.http.post<ValidationDecision>(`${this.baseUrl}/api/v1/security/validation/test-payload`, { path, body })
      .pipe(catchError(this.handleError));
  }

  // --------------------------------------------------------------------------
  // Phase 9.3 — Atomic Inline Rate Limiting & L7 Burst Protection APIs
  // --------------------------------------------------------------------------

  getRateLimitMetrics(): Observable<RateLimitMetrics> {
    return this.http.get<RateLimitMetrics>(`${this.baseUrl}/api/v1/security/ratelimit/metrics`)
      .pipe(catchError(this.handleError));
  }

  upsertRateLimitPolicy(policy: RateLimitPolicy): Observable<RateLimitPolicy> {
    return this.http.post<RateLimitPolicy>(`${this.baseUrl}/api/v1/security/ratelimit/policies`, policy)
      .pipe(catchError(this.handleError));
  }

  probeRateLimit(clientIp: string, path: string): Observable<RateLimitDecision> {
    return this.http.post<RateLimitDecision>(`${this.baseUrl}/api/v1/security/ratelimit/probe`, { clientIp, path })
      .pipe(catchError(this.handleError));
  }

  // --------------------------------------------------------------------------
  // Phase 9.4 — East-West mTLS & Zero-Trust Service Identity APIs
  // --------------------------------------------------------------------------

  getMeshMtlsStatus(): Observable<MeshMtlsStatus> {
    return this.http.get<MeshMtlsStatus>(`${this.baseUrl}/api/v1/security/mesh/mtls-status`)
      .pipe(catchError(this.handleError));
  }

  verifyMeshXfcc(xfcc: string): Observable<MeshAttestationResult> {
    return this.http.post<MeshAttestationResult>(`${this.baseUrl}/api/v1/security/mesh/verify-xfcc`, { xfcc })
      .pipe(catchError(this.handleError));
  }

  // --------------------------------------------------------------------------
  // Phase 9.5 — Tamper-Evident Audit Ledger & Key Rotation APIs
  // --------------------------------------------------------------------------

  getAuditLedger(): Observable<AuditLedgerSummary> {
    return this.http.get<AuditLedgerSummary>(`${this.baseUrl}/api/v1/security/audit/ledger`)
      .pipe(catchError(this.handleError));
  }

  verifyAuditChain(): Observable<ChainVerificationResult> {
    return this.http.post<ChainVerificationResult>(`${this.baseUrl}/api/v1/security/audit/verify`, {})
      .pipe(catchError(this.handleError));
  }

  getKeyRotationStatus(): Observable<KeyRotationStatus> {
    return this.http.get<KeyRotationStatus>(`${this.baseUrl}/api/v1/security/audit/rotation-status`)
      .pipe(catchError(this.handleError));
  }

  rotateSigningKey(newSecret: string): Observable<KeyRotationStatus> {
    return this.http.post<KeyRotationStatus>(`${this.baseUrl}/api/v1/security/audit/rotate-key`, { newSecret })
      .pipe(catchError(this.handleError));
  }

  // --------------------------------------------------------------------------
  // Phase 9.6 — Persistent HA Policy State & Canary Kill-Switch APIs
  // --------------------------------------------------------------------------

  getPolicyControlStatus(): Observable<PolicyControlStatus> {
    return this.http.get<PolicyControlStatus>(`${this.baseUrl}/api/v1/security/policy-control/status`)
      .pipe(catchError(this.handleError));
  }

  togglePolicyKillSwitch(shadowAuditOnly: boolean, reason: string): Observable<PolicyControlStatus> {
    return this.http.post<PolicyControlStatus>(`${this.baseUrl}/api/v1/security/policy-control/kill-switch`, { shadowAuditOnly, reason })
      .pipe(catchError(this.handleError));
  }

  rollbackPolicyRule(ruleId: string, reason: string): Observable<PolicyRollbackResult> {
    return this.http.post<PolicyRollbackResult>(
      `${this.baseUrl}/api/v1/security/policy-control/rollback/${encodeURIComponent(ruleId)}`,
      { reason }
    ).pipe(catchError(this.handleError));
  }

  private handleError(error: HttpErrorResponse): Observable<never> {
    let problem: ProblemDetail;

    if (error.error && typeof error.error === 'object' && error.error.title) {
      problem = error.error as ProblemDetail;
    } else {
      problem = {
        title: error.statusText || 'Network Error',
        status: error.status || 0,
        detail: error.message || 'An unexpected error occurred while communicating with the ShieldOps API.'
      };
    }

    return throwError(() => problem);
  }
}
