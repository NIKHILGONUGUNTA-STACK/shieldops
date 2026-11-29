import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { OverviewComponent } from './overview.component';
import { SecurityApiService } from '../../core/services/security-api.service';
import { SecurityOverview } from '../../core/models/security.models';

describe('OverviewComponent', () => {
  let component: OverviewComponent;
  let fixture: ComponentFixture<OverviewComponent>;
  let apiSpy: jasmine.SpyObj<SecurityApiService>;

  const mockOverviewData: SecurityOverview = {
    totalEvents24h: 5400,
    totalAnomalies24h: 312,
    activeIncidentsCount: 4,
    incidentsBySeverity: { CRITICAL: 1, HIGH: 2, MEDIUM: 1 },
    incidentsByCategory: { BOLA: 3, RECON_PROBE: 1 },
    recentIncidents: [
      {
        id: 'inc-001',
        incidentFingerprint: 'fp-001',
        ruleId: 'RULE-BOLA-01',
        threatCategory: 'BOLA',
        severity: 'HIGH',
        status: 'OPEN',
        targetEntityValue: '10000000-0000-4000-8000-000000000001',
        eventCount: 3,
        firstDetectedAt: '2026-10-27T08:00:00Z',
        lastEventAt: '2026-10-27T08:02:00Z',
        summary: 'BOLA Violation: 3 unauthorized attempts'
      }
    ],
    topRulesTriggered: [{ ruleId: 'RULE-BOLA-01', count: 12 }],
    eventVolumeTrend: [{ bucketTime: '2026-10-27T08:00:00Z', eventCount: 45 }]
  };

  beforeEach(async () => {
    apiSpy = jasmine.createSpyObj('SecurityApiService', ['getOverview']);

    await TestBed.configureTestingModule({
      imports: [OverviewComponent],
      providers: [
        provideRouter([]),
        { provide: SecurityApiService, useValue: apiSpy }
      ]
    }).compileComponents();
  });

  it('should create and load overview data on initialization', () => {
    apiSpy.getOverview.and.returnValue(of(mockOverviewData));
    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();

    expect(component).toBeTruthy();
    expect(component.loading()).toBeFalse();
    expect(component.overview()?.totalEvents24h).toBe(5400);
    expect(component.overview()?.activeIncidentsCount).toBe(4);

    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.kpi-strip')).toBeTruthy();
    expect(compiled.textContent).toContain('5,400');
    expect(compiled.textContent).toContain('312');
  });

  it('should display error panel when overview API call fails', () => {
    apiSpy.getOverview.and.returnValue(throwError(() => ({
      title: 'Service Unavailable',
      status: 503,
      detail: 'Telemetry database connection timeout'
    })));

    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();

    expect(component.loading()).toBeFalse();
    expect(component.error()?.status).toBe(503);

    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.error-panel')).toBeTruthy();
    expect(compiled.textContent).toContain('Telemetry database connection timeout');
  });

  it('should reload data when time window changes', () => {
    apiSpy.getOverview.and.returnValue(of(mockOverviewData));
    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();

    expect(apiSpy.getOverview).toHaveBeenCalledWith(24);

    component.onWindowChange({ target: { value: '48' } } as unknown as Event);
    fixture.detectChanges();

    expect(component.selectedWindow()).toBe(48);
    expect(apiSpy.getOverview).toHaveBeenCalledWith(48);
  });

  it('should render the FinTech Assets INR presentation link card', () => {
    apiSpy.getOverview.and.returnValue(of(mockOverviewData));
    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    const fintechCard = compiled.querySelector('.fintech-card');
    expect(fintechCard).toBeTruthy();
    expect(fintechCard?.textContent).toContain('FINTECH ASSETS (INR)');
    expect(fintechCard?.textContent).toContain('₹16.15L');
    expect(fintechCard?.textContent).toContain('REF');
  });

  it('should render security operations shortcut navigation pills and recent incidents table', () => {
    apiSpy.getOverview.and.returnValue(of(mockOverviewData));
    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.quick-nav-bar')).toBeTruthy();
    expect(compiled.textContent).toContain('SECURITY OPERATIONS SHORTCUTS');

    const incidentsPanel = compiled.querySelector('.recent-incidents-panel');
    expect(incidentsPanel).toBeTruthy();
    expect(incidentsPanel?.textContent).toContain('Active Security Incidents (1)');
    expect(incidentsPanel?.textContent).toContain('fp-001');
  });

  it('should correctly calculate anomaly ratio percentage and numbers', () => {
    apiSpy.getOverview.and.returnValue(of(mockOverviewData));
    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;
    expect(component.calculateAnomalyRatio(mockOverviewData)).toBe('5.8');
    expect(component.calculateAnomalyRatioNumber(mockOverviewData)).toBe(6);
  });

  it('should generate scrollable calendar months starting strictly from Oct 2026 with future days blocked', () => {
    apiSpy.getOverview.and.returnValue(of(mockOverviewData));
    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;

    const months = component.getCalendarMonths(mockOverviewData);
    expect(months.length).toBe(3);
    expect(months[0].monthKey).toBe('2026-10');
    expect(months[0].label).toBe('October 2026');
    expect(months[1].monthKey).toBe('2026-11');
    expect(months[1].label).toBe('November 2026');
    expect(months[2].monthKey).toBe('2026-12');
    expect(months[2].label).toBe('December 2026');

    // Nov 30 should be future-blocked
    const novCurrentMonthCells = months[1].cells.filter(c => c.isCurrentMonth);
    const nov30 = novCurrentMonthCells.find(c => c.dayNumber === 30);
    expect(nov30?.isFutureBlocked).toBeTrue();

    // All Dec days should be future-blocked
    const decCurrentMonthCells = months[2].cells.filter(c => c.isCurrentMonth);
    expect(decCurrentMonthCells.length).toBe(31);
    expect(decCurrentMonthCells.every(c => c.isFutureBlocked)).toBeTrue();
  });

  it('should handle trajectory card local filtering and interactive hover details without page-wide refresh', () => {
    apiSpy.getOverview.and.returnValue(of(mockOverviewData));
    fixture = TestBed.createComponent(OverviewComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();

    // Trigger local 6H filter
    component.setTrajectoryRange('6h');
    expect(component.trajectoryRange()).toBe('6h');
    expect(component.trajectoryHours()).toBe(6);
    expect(component.getActiveWindowLabel()).toBe('past 6 hrs');
    expect(apiSpy.getOverview).toHaveBeenCalledWith(6);
    // Global page loading state remains false (zero whole-page reload)
    expect(component.loading()).toBeFalse();

    // Spline geometry calculation
    const spline = component.getSplineGeometry(mockOverviewData);
    expect(spline.points.length).toBe(1);
    expect(spline.peakCount).toBe(45);
    expect(spline.isEmpty).toBeFalse();

    // Hover interaction
    expect(component.hoverPoint()).toBeNull();
    component.hoverPoint.set(spline.points[0]);
    expect(component.hoverPoint()?.eventCount).toBe(45);
    expect(component.getThreatLevel(45)).toBe('Elevated traffic rate');

    // Mouse leave clears hover
    component.onChartMouseLeave();
    expect(component.hoverPoint()).toBeNull();
  });
});
