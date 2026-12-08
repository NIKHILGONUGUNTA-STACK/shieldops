/**
 * ShieldOps Security Operations Models & DTOs
 * Strictly aligned with Phase 5.2 backend response contracts.
 */

export interface SecurityOverview {
  totalEvents24h: number;
  totalAnomalies24h: number;
  activeIncidentsCount: number;
  incidentsBySeverity: Record<string, number>;
  incidentsByCategory: Record<string, number>;
  recentIncidents: IncidentSummary[];
  topRulesTriggered: RuleTriggerStat[];
  eventVolumeTrend: TimeSeriesBucket[];
}

export interface IncidentSummary {
  id: string;
  incidentFingerprint: string;
  ruleId: string;
  threatCategory: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  targetEntityValue: string;
  eventCount: number;
  firstDetectedAt: string;
  lastEventAt: string;
  summary: string;
}

export interface RuleTriggerStat {
  ruleId: string;
  count: number;
}

export interface TimeSeriesBucket {
  bucketTime: string;
  eventCount: number;
}

export type IncidentSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type IncidentStatus = 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED' | 'FALSE_POSITIVE';

export interface IncidentResponse {
  id: string;
  incidentFingerprint: string;
  ruleId: string;
  ruleVersion: string;
  threatCategory: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  targetEntityType: string;
  targetEntityValue: string;
  firstDetectedAt: string;
  lastEventAt: string;
  eventCount: number;
  summary: string;
  createdAt: string;
  updatedAt: string;
}

export interface IncidentPageResponse {
  incidents: IncidentResponse[];
  content?: IncidentResponse[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  first: boolean;
  last: boolean;
}

export interface EvidenceResponse {
  id: string;
  incidentId: string;
  ruleId: string;
  ruleVersion: string;
  evaluatedAt: string;
  confidenceScore: number;
  severity: IncidentSeverity;
  triggerCondition: string;
  distinctResourcesCount?: number;
  distinctResources?: number;
  contributingEventIds: string[];
  mitreTechnique: string;
  createdAt: string;
}

export interface IncidentStatusHistoryResponse {
  id: string;
  incidentId: string;
  previousStatus: IncidentStatus;
  newStatus: IncidentStatus;
  changedBy: string;
  changeReason: string;
  changedAt: string;
}

export interface IncidentStatusUpdateRequest {
  targetStatus: IncidentStatus;
  reason: string;
}

export interface PolicyDecisionResponse {
  id: string;
  incidentId: string;
  policyRule?: string;
  targetEntityType?: string;
  targetEntityValue?: string;
  recommendedAction: string;
  enforcementLevel: string;
  rationale?: string;
  reason?: string;
  confidenceScore?: number;
  decidedAt?: string;
  expiresAt?: string | null;
  createdAt: string;
}

export interface SecurityEventResponse {
  id: string;
  correlationId: string;
  timestamp: string;
  httpMethod: string;
  requestUri: string;
  routePattern: string;
  statusCode: number;
  durationMs: number;
  customerId: string | null;
  subject: string | null;
  sourceIp: string;
  userAgent: string | null;
  anomalyFlags: string | null;
  resourceType: string | null;
  resourceId: string | null;
  errorCode: string | null;
  simulationRunId?: string | null;
  simulationCampaignId?: string | null;
  simulationScenarioId?: string | null;
  simulationStage?: string | null;
  tenantId?: string | null;
  serviceName?: string | null;
}

export interface SecurityEventPageResponse {
  events: SecurityEventResponse[];
  content?: SecurityEventResponse[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  first: boolean;
  last: boolean;
}

export interface ProblemDetail {
  type?: string;
  title: string;
  status: number;
  detail: string;
  instance?: string;
  timestamp?: string;
}

export interface IncidentFilterParams {
  page?: number;
  size?: number;
  status?: IncidentStatus;
  severity?: IncidentSeverity;
  threatCategory?: string;
  sortBy?: string;
  sortField?: string;
  sortDirection?: 'asc' | 'desc';
  from?: string;
  to?: string;
}

export interface EventFilterParams {
  page?: number;
  size?: number;
  statusCode?: number;
  httpMethod?: string;
  customerId?: string;
  sourceIp?: string;
  anomalyFlags?: string;
  resourceType?: string;
  correlationId?: string;
  simulationRunId?: string;
  tenantId?: string;
  from?: string;
  to?: string;
}

export interface DiscoveredEndpointResponse {
  id: string;
  httpMethod: string;
  routeTemplate: string;
  serviceName: string;
  firstObservedAt: string;
  lastObservedAt: string;
  totalRequests: number;
  statusDistribution: { [key: string]: number };
  distinctStatusCodes: number[];
  averageLatencyMs: number | null;
}

export interface DiscoveredEndpointPageResponse {
  content: DiscoveredEndpointResponse[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  hasNext: boolean;
  hasPrevious: boolean;
  totalObservedEndpoints: number;
  totalObservedRequests: number;
  totalMonitoredServices: number;
}

export interface EndpointFilterParams {
  page?: number;
  size?: number;
  method?: string;
  service?: string;
  search?: string;
  sortBy?: string;
  sortDirection?: 'ASC' | 'DESC' | 'asc' | 'desc';
}

export interface DeclaredOperationResponse {
  id: string;
  specificationId: string;
  httpMethod: string;
  pathPattern: string;
  normalizedRoute: string;
  operationId: string | null;
  summary: string | null;
  description: string | null;
  tags: string | null;
  deprecated: boolean;
  serviceBoundary: string;
}

export interface ApiSpecificationResponse {
  id: string;
  name: string;
  description: string | null;
  version: string;
  revisionNumber?: number;
  openapiVersion: string;
  sourceFilename: string;
  contentHash: string;
  format: 'JSON' | 'YAML' | string;
  status: string;
  importedAt: string;
  importedBy: string;
  operationCount: number;
  pathCount: number;
  validationSummary: string;
  operations?: DeclaredOperationResponse[];
}

export interface ApiSpecificationPageResponse {
  content: ApiSpecificationResponse[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  hasNext: boolean;
  hasPrevious: boolean;
  totalSpecifications: number;
  totalOperations: number;
}

export interface SpecificationFilterParams {
  page?: number;
  size?: number;
  search?: string;
  status?: string;
}

export type ReconciliationCategory =
  | 'MATCHED'
  | 'OBSERVED_UNDOCUMENTED'
  | 'DOCUMENTED_UNOBSERVED'
  | 'METHOD_MISMATCH'
  | 'AMBIGUOUS';

export type ReconciliationPriority = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface ReconciliationItemResponse {
  id: string;
  httpMethod: string;
  normalizedRoute: string;
  pathPattern: string;
  category: ReconciliationCategory;
  specificationId: string | null;
  specificationName: string | null;
  specificationVersion: string | null;
  operationId: string | null;
  serviceBoundary: string;
  firstObservedAt: string | null;
  lastObservedAt: string | null;
  totalRequests: number;
  statusDistribution: { [key: string]: number };
  declaredMethodsForRoute: string[];
  observedMethodsForRoute: string[];
  windowStart: string;
  windowEnd: string;
  explanation: string;
  priority: ReconciliationPriority;
  priorityScore: number;
  matchingConfidence: string;
  authFailureCount: number;
  anomalyEventCount: number;
}

export interface PriorityContributingFactor {
  factorId: string;
  factorName: string;
  scoreDelta: number;
  rationale: string;
}

export interface InvestigationSpecMetadata {
  id: string;
  name: string;
  version: string;
  openapiVersion: string;
  format: string;
  sourceFilename: string;
  operationId: string | null;
  summary: string | null;
  description: string | null;
}

export interface InvestigationTelemetryEvidence {
  totalRequests: number;
  firstObservedAt: string | null;
  lastObservedAt: string | null;
  statusDistribution: { [key: string]: number };
  authFailureCount: number;
  anomalyEventCount: number;
  distinctStatusCodes: number[];
}

export interface InvestigationLinkedIncident {
  id: string;
  ruleId: string;
  threatCategory: string;
  severity: string;
  status: string;
  summary: string;
  firstDetectedAt: string;
}

export interface ReconciliationInvestigationResponse {
  id: string;
  httpMethod: string;
  normalizedRoute: string;
  pathPattern: string;
  category: ReconciliationCategory;
  priority: ReconciliationPriority;
  priorityScore: number;
  priorityRuleVersion: string;
  contributingFactors: PriorityContributingFactor[];
  matchingConfidence: string;
  confidenceRationale: string;
  confirmedVulnerability: boolean;
  serviceBoundary: string;
  specification: InvestigationSpecMetadata | null;
  telemetryEvidence: InvestigationTelemetryEvidence;
  windowHours: number;
  windowStart: string;
  windowEnd: string;
  declaredMethodsForRoute: string[];
  observedMethodsForRoute: string[];
  linkedIncidents: InvestigationLinkedIncident[];
  explicitLimitations: string[];
  recommendedSteps: string[];
}

export interface ReconciliationSummaryResponse {
  matchedCount: number;
  observedUndocumentedCount: number;
  documentedUnobservedCount: number;
  methodMismatchCount: number;
  ambiguousCount: number;
  totalEvaluated: number;
  coveragePercentage: number;
  windowHours: number;
  windowStart: string;
  windowEnd: string;
  specificationId: string | null;
  specificationName: string | null;
}

export interface ReconciliationPageResponse {
  content: ReconciliationItemResponse[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  hasNext: boolean;
  hasPrevious: boolean;
  summary: ReconciliationSummaryResponse;
}

export interface ReconciliationFilterParams {
  page?: number;
  size?: number;
  specId?: string;
  service?: string;
  method?: string;
  category?: ReconciliationCategory | string;
  priority?: ReconciliationPriority | string;
  windowHours?: number;
  from?: string;
  to?: string;
  search?: string;
  sortBy?: string;
  sortDirection?: 'asc' | 'desc' | 'ASC' | 'DESC';
}

// ---------------------------------------------------------------------------
// Phase 6.5: API Endpoint Intelligence, Observation History & Spec Evolution
// ---------------------------------------------------------------------------

export interface EndpointSpecMetadata {
  specificationId: string;
  specificationName: string;
  specificationVersion: string;
  specificationRevision: number;
  declaredPath: string;
  declaredMethod: string;
  declaredOperationId: string | null;
  declaredSummary: string | null;
}

export interface EndpointReconciliationStatus {
  status: ReconciliationCategory | string;
  coveragePercent: number;
  matchingSpecification: string | null;
  reconciledAt: string;
}

export interface EndpointPrioritizationDetail {
  priorityScore: number;
  priorityLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confirmedVulnerability: boolean;
  primaryReason: string;
  contributingFactors: Array<{
    factor: string;
    scoreImpact: number;
    explanation: string;
  }>;
  evaluatedAt: string;
}

export interface EndpointLinkedIncident {
  incidentId: string;
  title: string;
  severity: string;
  status: string;
  eventType: string;
  clientIp: string;
  timestamp: string;
}

export interface EndpointIntelligenceResponse {
  endpointId: string;
  httpMethod: string;
  normalizedRoute: string;
  serviceBoundary: string;
  stableHash: string;
  firstObservedAt: string;
  lastObservedAt: string;
  totalRequests: number;
  distinctStatusCodes: number[];
  statusDistribution: Record<string, number>;
  averageLatencyMs: number | null;
  minLatencyMs: number | null;
  maxLatencyMs: number | null;
  specification: EndpointSpecMetadata | null;
  reconciliation: EndpointReconciliationStatus | null;
  discrepancyPrioritization: EndpointPrioritizationDetail | null;
  relatedIncidents: EndpointLinkedIncident[];
  inferredService: boolean;
  confirmedVulnerability: boolean;
  telemetryWindowHours: number;
}

export interface ObservationTimeBucket {
  bucketTimestamp: string;
  requestCount: number;
  status2xx: number;
  status3xx: number;
  status4xx: number;
  status5xx: number;
  avgLatencyMs: number | null;
  minLatencyMs: number | null;
  maxLatencyMs: number | null;
}

export interface EndpointObservationHistoryResponse {
  endpointId: string;
  httpMethod: string;
  normalizedRoute: string;
  serviceBoundary: string;
  windowHours: number;
  bucketIntervalMinutes: number;
  totalRequestsInWindow: number;
  retentionLimitHours: number;
  windowStart: string;
  windowEnd: string;
  buckets: ObservationTimeBucket[];
}

export interface EndpointSecurityEvent {
  eventId: string;
  clientIp: string;
  statusCode: number;
  anomalyScore: number;
  blocked: boolean;
  riskLevel: string;
  failureReason: string | null;
  timestamp: string;
}

export interface EndpointSecurityHistoryResponse {
  endpointId: string;
  httpMethod: string;
  normalizedRoute: string;
  windowHours: number;
  totalAuthFailures: number;
  totalAnomalies: number;
  totalBlocked: number;
  confirmedVulnerability: boolean;
  recentSecurityEvents: EndpointSecurityEvent[];
  linkedIncidents: EndpointLinkedIncident[];
}

export interface OperationChange {
  httpMethod: string;
  pathPattern: string;
  operationId: string | null;
  changeType: 'ADDED' | 'REMOVED' | 'MODIFIED' | 'UNCHANGED';
  fieldChanges: string[];
  baseOperation: any | null;
  targetOperation: any | null;
}

export interface SpecificationDiffResponse {
  baseSpecId: string;
  baseSpecName: string;
  baseSpecVersion: string;
  baseRevisionNumber: number;
  targetSpecId: string;
  targetSpecName: string;
  targetSpecVersion: string;
  targetRevisionNumber: number;
  comparedAt: string;
  addedCount: number;
  removedCount: number;
  modifiedCount: number;
  unchangedCount: number;
  changes: OperationChange[];
}

// ==========================================
// Phase 7.1: API Security Posture Assessment
// ==========================================

export type AssessmentDimensionType =
  | 'EXPOSURE'
  | 'AUTHENTICATION'
  | 'AUTHORIZATION'
  | 'DATA_SENSITIVITY'
  | 'BEHAVIORAL'
  | 'SPECIFICATION';

export type DimensionStatus = 'VERIFIED' | 'FINDING' | 'UNKNOWN';

export type OverallPosture = 'ADEQUATE' | 'ATTENTION_REQUIRED' | 'INSUFFICIENT_EVIDENCE';

export type EvidenceSourceType =
  | 'OPENAPI_SPEC'
  | 'WIRE_TELEMETRY'
  | 'SECURITY_INCIDENT'
  | 'GATEWAY_CONFIG'
  | 'RECONCILIATION_ENGINE';

export interface PostureEvidenceItem {
  sourceType: EvidenceSourceType;
  description: string;
  metricValue: string | null;
  observedAt: string | null;
}

export interface DimensionAssessment {
  dimension: AssessmentDimensionType;
  status: DimensionStatus;
  summary: string;
  evidence: PostureEvidenceItem[];
  limitations: string;
  recommendedActions: string[];
}

export interface EndpointPostureResponse {
  endpointId: string;
  httpMethod: string;
  normalizedRoute: string;
  serviceBoundary: string;
  assessmentTimestamp: string;
  assessmentRuleVersion: string;
  overallPosture: OverallPosture;
  evidenceCoveragePercentage: number;
  dimensions: Record<AssessmentDimensionType, DimensionAssessment>;
  totalFindingsCount: number;
  confirmedVulnerability: boolean;
  overallExplanation: string;
  recommendedSteps: string[];
  lastObservedAt: string | null;
  firstObservedAt: string | null;
  totalRequests: number;
}

export interface PostureSummaryResponse {
  totalAssessedEndpoints: number;
  adequateCount: number;
  attentionRequiredCount: number;
  insufficientEvidenceCount: number;
  verifiedDimensionsCount: number;
  findingDimensionsCount: number;
  unknownDimensionsCount: number;
  averageEvidenceCoveragePercentage: number;
  distributionByService: Record<string, number>;
  distributionByPosture: Record<string, number>;
  assessmentRuleVersion: string;
  assessedAt: string;
}

export interface PosturePageResponse {
  content: EndpointPostureResponse[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  hasNext: boolean;
  hasPrevious: boolean;
  summary: PostureSummaryResponse;
}

export interface PostureFilterParams {
  page?: number;
  size?: number;
  service?: string;
  posture?: string;
  dimension?: string;
  dimensionStatus?: string;
  search?: string;
  windowHours?: number;
}

// ============================================================================
// Phase 7.2.4.1 — Sensitive Data Classification Models
// ============================================================================

export type DataSensitivityLevel = 'UNKNOWN' | 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';

export type ResourceOwnershipRequirement = 'NONE' | 'OWNER_CUSTOMER' | 'INTERNAL_SERVICE' | 'ANALYST_ROLE';

export type ClassificationConfidence = 'CONFIRMED' | 'PROVISIONAL' | 'UNKNOWN';

export interface FieldClassification {
  serviceBoundary: string;
  httpMethod: string;
  routeTemplate: string;
  fieldPath: string;
  dataClassification: DataSensitivityLevel;
  classificationRationale: string;
  approvedAccessRoles: string[];
  resourceOwnershipRequirements: ResourceOwnershipRequirement;
  schemaSource: string;
  confidence: ClassificationConfidence;
  policyVersion: string;
  manualReviewRequired: boolean;
}

export interface EndpointDataClassification {
  endpointId: string;
  serviceBoundary: string;
  httpMethod: string;
  routeTemplate: string;
  highestSensitivity: DataSensitivityLevel;
  totalFields: number;
  classifiedFieldsCount: number;
  unclassifiedFieldsCount: number;
  manualReviewRequiredCount: number;
  fields: FieldClassification[];
  lastEvaluatedAt: string;
}

export interface ServiceClassificationSummary {
  serviceBoundary: string;
  totalEndpoints: number;
  totalFields: number;
  classifiedFields: number;
  unclassifiedFields: number;
  coveragePercentage: number;
  manualReviewRequiredCount: number;
  sensitivityBreakdown: Record<string, number>;
}

export interface SensitiveDataInventorySummary {
  totalMonitoredEndpoints: number;
  totalDiscoveredFields: number;
  totalClassifiedFields: number;
  totalUnclassifiedFields: number;
  overallCoveragePercentage: number;
  totalManualReviewRequired: number;
  sensitivityBreakdown: Record<string, number>;
  services: ServiceClassificationSummary[];
  generatedAt: string;
}

export interface SensitiveDataInventoryPageResponse {
  endpoints: EndpointDataClassification[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  first: boolean;
  last: boolean;
  summary: SensitiveDataInventorySummary;
}

export interface SensitiveDataFilterParams {
  page?: number;
  size?: number;
  service?: string;
  sensitivity?: DataSensitivityLevel | string;
  manualReviewRequired?: boolean;
  search?: string;
  sortBy?: string;
  sortDirection?: string;
}

// ============================================================================
// Phase 7.2.4.2 — Data Leakage & BOLA Detection Models
// ============================================================================

export type DataLeakageCategory =
  | 'BOLA_CONFIRMED_LEAK'
  | 'BOLA_ATTEMPT'
  | 'BOLA_PROBE_CAMPAIGN'
  | 'SENSITIVE_DATA_EXPOSURE'
  | 'EXCESSIVE_DATA_EXTRACTION'
  | 'DATA_EXFILTRATION_CAMPAIGN'
  | 'EXCESSIVE_DATA_EXPOSURE'
  | 'LOW_AND_SLOW_EXTRACTION'
  | 'DISTRIBUTED_EXTRACTION'
  | 'PAGINATION_EXTRACTION'
  | 'MULTI_RESOURCE_EXTRACTION';

export interface DataLeakageSummaryResponse {
  totalLeakageIncidents: number;
  confirmedBolaLeaks: number;
  deniedBolaAttempts: number;
  sensitiveDataExposures: number;
  bulkExtractionEvents: number;
  multiStageCampaigns: number;
  excessiveDataExposures?: number;
  lowAndSlowExtractions?: number;
  distributedExtractions?: number;
  paginationExtractions?: number;
  multiResourceExtractions?: number;
  incidentsBySeverity: Record<string, number>;
  incidentsByStatus: Record<string, number>;
  recentIncidents: IncidentResponse[];
  generatedAt: string;
}

// ============================================================================
// Phase 7.2.4.4 — Excessive Data Exposure & Advanced Bulk Extraction Models
// ============================================================================

export interface ExtractionAnalyticsResponse {
  totalExtractionIncidents: number;
  rapidExtractionCount: number;
  lowAndSlowExtractionCount: number;
  distributedExtractionCount: number;
  paginationExtractionCount: number;
  multiResourceExtractionCount: number;
  excessiveDataExposureCount: number;
  highRiskFieldsExposedCount: number;
  schemaDriftCount: number;
  generatedAt: string;
}

export interface DataLeakageRuleInfoResponse {
  ruleId: string;
  ruleVersion: string;
  name: string;
  description: string;
  threatCategory: string;
  defaultSeverity: string;
  enabled: boolean;
  triggerConditionExplanation: string;
}

export interface DataLeakageFilterParams {
  page?: number;
  size?: number;
  category?: string;
  severity?: string;
  status?: string;
  search?: string;
}

// ============================================================================
// Phase 7.2.4.3 — Detection Robustness & Research Evaluation Models
// ============================================================================

export interface ModeBenchmarkMetrics {
  mode: string;
  totalScenarios: number;
  totalBenign: number;
  totalMalicious: number;
  truePositives: number;
  falsePositives: number;
  trueNegatives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  f1Score: number;
  accuracy: number;
  falsePositiveRate: number;
  specificity: number;
  medianLatencyMs: number;
  p95LatencyMs: number;
  processingOverheadMs: number;
}

export interface RobustnessFindingResponse {
  testCase: string;
  category: string;
  expectedBehavior: string;
  observedBehavior: string;
  passed: boolean;
  details: string;
}

export interface ComparativeBenchmarkResponse {
  datasetSize: number;
  isolatedRules: ModeBenchmarkMetrics;
  contextualCorrelation: ModeBenchmarkMetrics;
  robustnessFindings: RobustnessFindingResponse[];
  generatedAt: string;
}

// ============================================================================
// Phase 7.3.6 — Research Evaluation & Experimental Validation Models
// ============================================================================

export interface AblationResponse {
  dimension: string;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  f1Delta: number;
}

export interface EvaluationBenchmarkResponse {
  datasetId: string;
  datasetVersion: string;
  manifestHash: string;
  totalScenarios: number;
  benignCount: number;
  maliciousCount: number;
  ambiguousCount: number;
  incompleteCount: number;
  isolatedScenarioMetrics: ModeBenchmarkMetrics;
  contextualScenarioMetrics: ModeBenchmarkMetrics;
  isolatedEventMetrics?: ModeBenchmarkMetrics;
  contextualEventMetrics?: ModeBenchmarkMetrics;
  isolatedCampaignMetrics?: ModeBenchmarkMetrics;
  contextualCampaignMetrics?: ModeBenchmarkMetrics;
  ablationResults: AblationResponse[];
  robustnessFindings: RobustnessFindingResponse[];
  executedAt: string;
}

// ============================================================================
// Phase 7.2.4.5 — Multi-Stage Exfiltration Campaign Models
// ============================================================================

export type CampaignStage =
  | 'RECONNAISSANCE'
  | 'AUTHORIZATION_PROBING'
  | 'RESOURCE_DISCOVERY'
  | 'SENSITIVE_DATA_ACCESS'
  | 'BULK_EXTRACTION'
  | 'MULTI_DOMAIN_EXTRACTION';

export type CampaignStatus =
  | 'OPEN'
  | 'INVESTIGATING'
  | 'ESCALATED'
  | 'RESOLVED'
  | 'FALSE_POSITIVE';

export type CampaignEvidenceCompleteness =
  | 'COMPLETE'
  | 'INCOMPLETE'
  | 'DEGRADED';

export interface CampaignResponse {
  id: string;
  name: string;
  tenantId: string;
  correlationIdentity: string;
  status: CampaignStatus;
  riskScore: number;
  riskCategory: string;
  severity: string;
  stagesObserved: CampaignStage[];
  currentStage: CampaignStage;
  evidenceCompleteness: CampaignEvidenceCompleteness;
  firstObservedAt: string;
  lastObservedAt: string;
  eventCount: number;
  distinctServices: number;
  distinctResources: number;
  description: string;
}

export interface CampaignPageResponse {
  content: CampaignResponse[];
  campaigns?: CampaignResponse[];
  totalElements: number;
  totalPages: number;
  page: number;
  size: number;
}

export interface CampaignTimelineEvent {
  id: string;
  campaignId: string;
  eventId: string;
  eventTimestamp: string;
  stage: CampaignStage;
  httpMethod: string;
  route: string;
  statusCode: number;
  details: string;
  riskContribution: number;
}

export interface CampaignStatusHistory {
  id: string;
  campaignId: string;
  fromStatus: CampaignStatus;
  toStatus: CampaignStatus;
  transitionReason: string;
  changedBy: string;
  changedAt: string;
}

export interface CampaignRiskAssessment {
  riskScore: number;
  riskCategory: string;
  severity: string;
  scoreBreakdown: Record<string, number>;
  keyRiskIndicators: string[];
}

export interface CampaignEvidenceDetailsResponse {
  campaignId: string;
  incidentIds: string[];
  evidenceUris: string[];
  missingEvidenceReasons: string[];
  completeness: CampaignEvidenceCompleteness;
}

export interface CampaignStatusUpdateRequest {
  targetStatus: CampaignStatus;
  transitionReason: string;
}



// ==========================================
// Phase 7.2.4.6: Adaptive Security Response & Policy Decision Engine
// ==========================================

export type PolicyAction =
  | 'MONITOR_ACTIVITY'
  | 'REVIEW_AUTHORIZATION'
  | 'ESCALATE_INCIDENT'
  | 'REVIEW_DATA_EXPOSURE'
  | 'INVESTIGATE_ACTIVITY'
  | 'PRIORITIZE_CAMPAIGN'
  | 'REQUEST_ADDITIONAL_EVIDENCE';

export type PolicyStatus =
  | 'RECOMMENDED'
  | 'UNDER_REVIEW'
  | 'APPROVED'
  | 'REJECTED'
  | 'SUPERSEDED';

export type PolicyCategory =
  | 'RECONNAISSANCE'
  | 'AUTHORIZATION'
  | 'DATA_EXPOSURE'
  | 'EXTRACTION'
  | 'CAMPAIGN'
  | 'EVIDENCE_INTEGRITY';

export interface SecurityPolicyResponse {
  id: string;
  name: string;
  version: string;
  category: PolicyCategory;
  recommendedAction: PolicyAction;
  description: string;
  enabled: boolean;
  severityThreshold: number;
  conditionExpression: string;
  effectiveFrom: string;
  updatedAt: string;
}

export interface AdaptivePolicyDecisionResponse {
  id: string;
  incidentId: string | null;
  campaignId: string | null;
  policyId: string;
  policyVersion: string;
  category: PolicyCategory;
  riskLevel: string;
  recommendedAction: PolicyAction;
  enforcementLevel: string;
  rationale: string;
  supportingEvidence: string[];
  identityContext: string;
  tenantId: string;
  evidenceCompleteness: CampaignEvidenceCompleteness;
  evidenceSnapshot: string;
  status: PolicyStatus;
  analystUser: string | null;
  analystAction: string | null;
  analystRationale: string | null;
  analystActionAt: string | null;
  createdAt: string;
  expiresAt: string | null;
  updatedAt: string;
}

export interface PolicyDecisionPageResponse {
  content: AdaptivePolicyDecisionResponse[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
}

export interface PolicyApprovalRequest {
  analystUser: string;
  comments?: string;
}

export interface PolicyRejectionRequest {
  analystUser: string;
  rationale: string;
  comments?: string;
}

export interface PolicyUpdateRequest {
  name?: string;
  description?: string;
  enabled?: boolean;
  severityThreshold?: number;
  conditionExpression?: string;
  changedBy: string;
  changeReason: string;
}

export interface PolicyDecisionAction {
  id: string;
  decisionId: string;
  action: string;
  performedBy: string;
  rationale: string | null;
  comments: string | null;
  actionAt: string;
}

export interface PolicyAuditHistory {
  id: string;
  policyId: string;
  previousVersion: string;
  newVersion: string;
  changeReason: string;
  changedBy: string;
  changedAt: string;
  snapshotData: string;
}

// =========================================================================
// Simulation Orchestration & Campaign Models (Phase 7.3.1)
// =========================================================================

export type SimulationRunStatus = 'PENDING' | 'RUNNING' | 'PAUSED' | 'STOPPED' | 'COMPLETED' | 'INTERRUPTED' | 'FAILED';

export interface SimulationScenario {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  isImplemented: boolean;
  tags: string[];
  targetEndpoints: string[];
  expectedOutcomes: string[];
}

export interface SimulationCampaignStage {
  stageNumber: number;
  name: string;
  scenarioId: string;
  iterations: number;
  delayBetweenRequestsMs: number;
  expectedDetectionRules: string[];
  expectedIncidents: number;
  expectedCampaigns: number;
  expectedPolicyActions: string[];
  timeoutSeconds: number;
}

export interface SimulationCampaignTemplate {
  id: string;
  name: string;
  description: string;
  stages: SimulationCampaignStage[];
  trafficMix: 'SEQUENTIAL' | 'CONCURRENT' | 'MIXED';
  defaultRequestRate: number;
  defaultConcurrency: number;
  defaultDurationSeconds: number;
  tags: string[];
}

export interface SimulationRunConfig {
  templateId?: string;
  scenarioIds?: string[];
  durationSeconds?: number;
  requestRate?: number;
  concurrency?: number;
  trafficMix?: string;
  deterministicSeed?: number;
  tenantIds?: string[];
  targetEndpoints?: string[];
  dryRun?: boolean;
}

export interface ExpectedVsActualAssertion {
  assertionType: string;
  targetIdentifier: string;
  expected: any;
  actual: any;
  passed: boolean;
  details: string;
}

export interface SimulationStageResult {
  stageNumber: number;
  stageName: string;
  scenarioId: string;
  status: 'PASSED' | 'FAILED' | 'RUNNING' | 'SKIPPED';
  totalRequests: number;
  successfulRequests: number;
  failedRequests: number;
  startTime: string;
  endTime: string;
  durationMs: number;
  assertionResults: ExpectedVsActualAssertion[];
  errorMessage?: string;
}

export interface SimulationRunResponse {
  runId: string;
  campaignId: string;
  templateId: string;
  status: SimulationRunStatus;
  startTime: string;
  endTime?: string;
  config: SimulationRunConfig;
  stages: SimulationStageResult[];
  totalRequests: number;
  requests2xx: number;
  requests4xx: number;
  requests5xx: number;
  allAssertionsPassed: boolean;
  provenanceMetadata: Record<string, any>;
}

export interface SimulationReport {
  runId: string;
  campaignId: string;
  templateId: string;
  status: SimulationRunStatus;
  startTime: string;
  endTime: string;
  durationMs: number;
  config: SimulationRunConfig;
  totalStages: number;
  passedStages: number;
  failedStages: number;
  totalRequests: number;
  requests2xx: number;
  requests4xx: number;
  requests5xx: number;
  stages: SimulationStageResult[];
  detectionAttribution: Record<string, any>;
  provenance: Record<string, any>;
  markdownReport: string;
}



// ============================================================================
// Phase 7.3.2: SOC Operations & Observability Models
// ============================================================================

export interface ObservedIpRecord {
  ipAddress: string;
  firstSeen: string;
  lastSeen: string;
  totalRequests: number;
  requests2xx: number;
  requests4xx: number;
  requests5xx: number;
  errorRate: number;
  uniqueEndpointsCount: number;
  suspiciousActivityCount: number;
  tenantCount: number;
  identityCount: number;
  reputationStatus: string;
  reputationSource: string;
}

export interface NetworkIntelligenceResponse {
  windowHours: number;
  totalObservedIps: number;
  observedIps: ObservedIpRecord[];
}

export interface ObservedIdentityRecord {
  subject: string;
  customerId?: string;
  roles?: string;
  firstSeen: string;
  lastSeen: string;
  totalRequests: number;
  requests2xx: number;
  requests4xx: number;
  requests5xx: number;
  uniqueIpsCount: number;
  tenantCount: number;
  anomalousEventsCount: number;
  riskCategory: 'HIGH_RISK' | 'ELEVATED' | 'BENIGN';
}

export interface IdentityIntelligenceResponse {
  windowHours: number;
  totalObservedIdentities: number;
  observedIdentities: ObservedIdentityRecord[];
}

export interface TenantActivityRecord {
  tenantId: string;
  firstSeen: string;
  lastSeen: string;
  totalRequests: number;
  requests2xx: number;
  requests4xx: number;
  requests5xx: number;
  uniqueIdentitiesCount: number;
  uniqueIpsCount: number;
  errorRate: number;
}

export interface TenantActivityResponse {
  windowHours: number;
  totalObservedTenants: number;
  tenants: TenantActivityRecord[];
}

export interface JvmMetrics {
  heapUsedBytes: number;
  heapMaxBytes: number;
  heapTotalBytes: number;
  heapFreeBytes: number;
  activeThreads: number;
  peakThreads: number;
  daemonThreads: number;
  processCpuLoad: number;
  systemCpuLoad: number;
}

export interface DatabaseMetrics {
  status: string;
  activeConnections: number;
  idleConnections: number;
  totalConnections: number;
  maxConnections: number;
}

export interface RedisMetrics {
  status: string;
  streamKey: string;
  streamLength: number | null;
  pingResponse: string | null;
}

export interface TelemetryPipelineMetrics {
  totalEventsPersisted: number;
  eventsLastHour: number;
  latestEventTimestamp: string | null;
  freshnessSeconds: number;
  failureCount: number;
}

export interface InfrastructureObservabilityResponse {
  timestamp: string;
  gatewayStatus: 'HEALTHY' | 'DEGRADED';
  uptimeSeconds: number;
  jvm: JvmMetrics;
  database: DatabaseMetrics;
  redis: RedisMetrics;
  telemetryPipeline: TelemetryPipelineMetrics;
}

// ============================================================================
// Phase 7.6 — Multi-Tenant Administration, Webhook Alerts & Compliance Export
// ============================================================================

export interface ComplianceFrameworkAssessment {
  frameworkName: string;
  standardVersion: string;
  scorePercentage: number;
  status: string;
  totalControls: number;
  compliantControls: number;
  nonCompliantControls: number;
  controlAuditMap: Record<string, string>;
}

export interface SecurityComplianceReportResponse {
  reportId: string;
  generatedAt: string;
  overallScorePercent: number;
  certificationReadiness: string;
  totalAssessedEndpoints: number;
  frameworks: ComplianceFrameworkAssessment[];
  executiveSummary: string;
  keyStrengths: string[];
  recommendedRemediations: string[];
}

export interface SecurityPostureExportResponse {
  exportId: string;
  exportedAt: string;
  totalEndpoints: number;
  summary: PostureSummaryResponse;
  endpoints: EndpointPostureResponse[];
}


// ============================================================================
// Phase 8.1 — Autonomous SOAR & Closed-Loop Threat Mitigation Models
// ============================================================================

export interface WafBanRule {
  id: string;
  ipOrCidr: string;
  reason: string;
  incidentId: string;
  bannedAt: string;
  expiresAt: string;
  source: string;
  active: boolean;
}

export interface WafBanRequest {
  ipOrCidr: string;
  reason: string;
  incidentId?: string;
  ttlHours?: number;
  source?: string;
}

export interface TokenRevocationRecord {
  jti: string;
  subject: string;
  reason: string;
  revokedAt: string;
  expiresAt: string;
}

export interface TokenRevokeRequest {
  jti: string;
  subject: string;
  reason: string;
  ttlHours?: number;
}

export interface SubjectRevokeRequest {
  subject: string;
  reason: string;
  retentionHours?: number;
}

export interface SoarTicket {
  id: string;
  incidentId: string;
  externalSystem: string;
  externalTicketId: string;
  title: string;
  severity: string;
  status: string;
  assignee: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateTicketRequest {
  incidentId: string;
  externalSystem: string;
  title: string;
  severity: string;
  assignee?: string;
}

export interface AdaptiveChallengeSession {
  sessionId: string;
  challengeNonce: string;
  reason: string;
  threatRisk: number;
  issuedAt: string;
  expiresAt: string;
  verified: boolean;
  clearanceExpiresAt?: string;
}

export interface ChallengeMetrics {
  activeChallenges: number;
  activeClearances: number;
  totalIssued: number;
  totalVerified: number;
  totalFailed: number;
}

// ============================================================================
// Phase 8.2 — Automated AI Adversary & Self-Healing Policy Synthesizer Models
// ============================================================================

export type AdversaryMutationStrategy =
  | 'STEP_SKIPPING'
  | 'TOKEN_SUBSTITUTION'
  | 'PARAMETER_TAMPERING'
  | 'OUT_OF_ORDER_TRAVERSAL'
  | 'RATE_JITTER';

export interface AdversaryProbeResult {
  probeId: string;
  method: string;
  path: string;
  sessionId: string;
  strategy: AdversaryMutationStrategy;
  blocked: boolean;
  responseStatus: number;
  blockReason?: string;
  evasionDetail?: string;
}

export interface AdversaryCampaign {
  id: string;
  name: string;
  targetEndpoint: string;
  strategy: AdversaryMutationStrategy;
  totalProbes: number;
  blockedProbes: number;
  evadedProbes: number;
  evasionRate: number;
  status: string;
  startedAt: string;
  completedAt?: string;
  evasionTraces: AdversaryProbeResult[];
}

export interface CandidatePolicy {
  id: string;
  ruleId: string;
  targetMethod: string;
  targetPathPattern: string;
  requiredPredecessors: string[];
  description: string;
  confidenceScore: number;
  shadowEvaluationsCount: number;
  shadowFalsePositives: number;
  shadowFpr: number;
  status: 'CANDIDATE' | 'EVALUATING' | 'SAFE_FOR_PROMOTION' | 'PROMOTED' | 'REJECTED';
  createdAt: string;
  promotedAt?: string;
  synthesizedFromCampaignId: string;
}

export interface PolicyVerificationResult {
  candidateId: string;
  ruleId: string;
  passed: boolean;
  regexSafe: boolean;
  cycleFree: boolean;
  slaNonInterferenceVerified: boolean;
  noShadowConflict: boolean;
  violations: string[];
  proofSummary: string;
  verifiedAt: string;
}

// ============================================================================
// Phase 8.3 — Multi-Region Federated Policy Consensus Models
// ============================================================================

export type FederationNodeStatus = 'HEALTHY' | 'SYNCING' | 'DEGRADED' | 'PARTITIONED';

export interface FederationNode {
  nodeId: string;
  region: string;
  status: FederationNodeStatus;
  endpointUrl: string;
  lastHeartbeat: string;
  latencyMs: number;
  epoch: number;
  stateMerkleRoot: string;
  vectorClock: { [nodeId: string]: number };
}

export type FederatedPolicyType = 'WAF_IP_BAN' | 'TOKEN_REVOCATION' | 'WORKFLOW_RULE' | 'ADAPTIVE_CHALLENGE';
export type FederatedPolicyAction = 'UPSERT' | 'REVOKE';

export interface FederatedPolicyPayload {
  policyId: string;
  policyType: FederatedPolicyType;
  action: FederatedPolicyAction;
  originNodeId: string;
  originEpoch: number;
  vectorClock: { [nodeId: string]: number };
  payloadJson: string;
  cryptographicSignature: string;
  timestamp: string;
}

export interface ConsensusVerificationResult {
  synchronizedStatus: boolean;
  totalNodes: number;
  healthyNodeCount: number;
  divergentNodeCount: number;
  globalMerkleRoot: string;
  nodeStates: { [nodeId: string]: string };
  totalPolicies: number;
  conflictCount: number;
  lastConsensusTime: string;
}

// ============================================================================
// Phase 8.4: Real-Time Graph Threat Intelligence & Syndicate Detection
// ============================================================================

export type GraphNodeType = 'IP_ADDRESS' | 'JWT_SUBJECT' | 'CUSTOMER_ID' | 'ACCOUNT_ID' | 'API_ROUTE' | 'DEVICE_FINGERPRINT';
export type GraphEdgeType = 'ACCESSED' | 'TRANSFERRED_TO' | 'AUTHED_FROM' | 'TARGETED';

export interface GraphNode {
  id: string;
  nodeType: GraphNodeType;
  label: string;
  riskScore: number;
  clusterId?: string;
  centralityScore: number;
  metadata?: { [key: string]: any };
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  edgeType: GraphEdgeType;
  weight: number;
  eventCount: number;
  lastObservedAt: string;
  metadata?: { [key: string]: any };
}

export interface SyndicateCluster {
  id: string;
  name: string;
  riskScore: number;
  nodeIds: string[];
  primaryThreatVector: string;
  distinctIps: number;
  distinctAccounts: number;
  totalFinancialVolumeUsd: number;
  totalFinancialVolumeInr: number;
  quarantined: boolean;
  detectedAt: string;
}

export interface BlastRadiusReport {
  seedNodeId: string;
  seedNodeType?: GraphNodeType;
  totalReachableNodes: number;
  reachableAccounts: string[];
  estimatedFinancialExposureUsd: number;
  estimatedFinancialExposureInr: number;
  compromisedEntities: string[];
  maxHopDepth: number;
  quarantineCandidateNodeIds: string[];
}

export interface SecurityGraphTopology {
  nodes: GraphNode[];
  edges: GraphEdge[];
  clusters: SyndicateCluster[];
  totalNodes: number;
  totalEdges: number;
  totalClusters: number;
  analyzedAt: string;
}

export interface QuarantineClusterRequest {
  reason?: string;
  banIps?: boolean;
  revokeTokens?: boolean;
}

// ============================================================================
// Phase 9.2 — Inline Request Schema Validation & SSRF Defense Models
// ============================================================================

export interface ValidationDecision {
  allowed: boolean;
  violationCode: string;
  reason: string;
  blockedFields: string[];
  blockedUrls: string[];
  evaluatedAt: string;
}

export interface ValidationViolationRecord {
  path: string;
  violationCode: string;
  blockedFields?: string[];
  blockedUrls?: string[];
  timestamp: string;
}

export interface ValidationSummary {
  totalPayloadsValidated: number;
  massAssignmentBlocked: number;
  payloadLimitBlocked: number;
  totalUrlsChecked: number;
  ssrfBlockedCount: number;
  recentSsrfBlocked: string[];
  recentViolations: ValidationViolationRecord[];
}

// ============================================================================
// Phase 9.3 — Atomic Inline Rate Limiting & L7 Burst Protection Models
// ============================================================================

export interface RateLimitPolicy {
  tier: string;
  requestsPerWindow: number;
  windowSeconds: number;
  enabled: boolean;
}

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetEpochSeconds: number;
  retryAfterSeconds: number;
  bucketKey: string;
  tier: string;
  mode: string;
}

export interface RateLimitShedEvent {
  bucketKey: string;
  tier: string;
  path: string;
  mode: string;
  retryAfterSeconds: number;
  timestamp: string;
}

export interface RateLimitMetrics {
  totalEvaluated: number;
  totalAllowed: number;
  totalShed: number;
  fallbackActivations: number;
  activeLocalBuckets: number;
  policies: RateLimitPolicy[];
  recentShedEvents: RateLimitShedEvent[];
}

// ============================================================================
// Phase 9.4 — Enforced East-West mTLS & Zero-Trust Service Identity Models
// ============================================================================

export interface VerifiedMeshPeer {
  spiffeId: string;
  trustDomain: string;
  verifiedCalls: number;
  lastSeenAt: string;
}

export interface MeshRejectionEvent {
  code: string;
  spiffeId: string;
  reason: string;
  timestamp: string;
}

export interface MeshMtlsStatus {
  strictMtlsEnabled: boolean;
  trustDomain: string;
  allowedSpiffePrefix: string;
  totalChecked: number;
  verifiedCount: number;
  rejectedCount: number;
  verifiedPeers: VerifiedMeshPeer[];
  recentRejections: MeshRejectionEvent[];
  checkedAt: string;
}

export interface MeshAttestationResult {
  allowed: boolean;
  spiffeId: string | null;
  code: string;
  reason: string;
}

// ============================================================================
// Phase 9.5 — Tamper-Evident Audit Ledger & Key Rotation Models
// ============================================================================

export interface AuditLedgerEntry {
  id?: number;
  seqIndex: number;
  actor: string;
  action: string;
  target: string;
  payloadSummary: string;
  prevHash: string;
  entryHash: string;
  createdAtIso: string;
}

export interface ChainVerificationResult {
  status: 'INTACT' | 'TAMPER_DETECTED';
  verifiedCount: number;
  totalEntries: number;
  tamperedSeqIndex: number | null;
  latestHash: string;
  message: string;
  verifiedAt: string;
}

export interface AuditLedgerSummary {
  verification: ChainVerificationResult;
  entries: AuditLedgerEntry[];
}

export interface KeyRotationStatus {
  keyVersion: number;
  graceWindowActive: boolean;
  lastRotatedAt: string;
}

// ============================================================================
// Phase 9.6 — Persistent HA Policy State & Canary Kill-Switch Models
// ============================================================================

export interface RuntimePolicyRecord {
  policyId: string;
  policyType: string;
  targetPattern: string;
  status: string;
  payloadJson: string;
  updatedAtIso: string;
}

export interface PersistentWafRuleRecord {
  banId: string;
  ipOrCidr: string;
  reason: string;
  incidentId: string;
  active: boolean;
  updatedAtIso: string;
}

export interface PolicyControlStatus {
  enforcementMode: 'ENFORCING' | 'SHADOW_AUDIT_ONLY';
  shadowAuditOnly: boolean;
  updatedBy: string;
  reason: string;
  updatedAtIso: string;
  rollbackCount: number;
  activeWafBanCount: number;
  activeWorkflowRuleCount: number;
  persistedPolicies: RuntimePolicyRecord[];
  persistedWafBans: PersistentWafRuleRecord[];
}

export interface PolicyRollbackResult {
  ruleId: string;
  status: string;
  removedFromWorkflow: boolean;
  revokedFromWaf: boolean;
  persistedPolicyUpdated: boolean;
  reason: string;
  rolledBackAt: string;
}






