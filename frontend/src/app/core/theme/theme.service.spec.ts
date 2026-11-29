import { TestBed } from '@angular/core/testing';
import { ThemeService, ThemeMode } from './theme.service';

describe('ThemeService', () => {
  let service: ThemeService;

  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.classList.remove('dark', 'light');

    TestBed.configureTestingModule({
      providers: [ThemeService]
    });
    service = TestBed.inject(ThemeService);
  });

  afterEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.classList.remove('dark', 'light');
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  it('should set theme to light and update DOM attributes', () => {
    service.setTheme('light');
    expect(service.theme()).toBe('light');
    expect(service.resolvedTheme()).toBe('light');
    expect(service.isLight()).toBeTrue();
    expect(service.isDark()).toBeFalse();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(document.documentElement.classList.contains('light')).toBeTrue();
    expect(document.documentElement.classList.contains('dark')).toBeFalse();
    expect(localStorage.getItem('aegis-theme')).toBe('light');
  });

  it('should set theme to dark and update DOM attributes', () => {
    service.setTheme('dark');
    expect(service.theme()).toBe('dark');
    expect(service.resolvedTheme()).toBe('dark');
    expect(service.isDark()).toBeTrue();
    expect(service.isLight()).toBeFalse();
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(document.documentElement.classList.contains('dark')).toBeTrue();
    expect(document.documentElement.classList.contains('light')).toBeFalse();
    expect(localStorage.getItem('aegis-theme')).toBe('dark');
  });

  it('should toggle theme from dark to light and vice versa', () => {
    service.setTheme('dark');
    expect(service.resolvedTheme()).toBe('dark');

    service.toggleTheme();
    expect(service.resolvedTheme()).toBe('light');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');

    service.toggleTheme();
    expect(service.resolvedTheme()).toBe('dark');
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
  });

  it('should restore theme from localStorage on initialization', () => {
    localStorage.setItem('aegis-theme', 'light');
    const newService = new ThemeService();
    expect(newService.theme()).toBe('light');
    expect(newService.resolvedTheme()).toBe('light');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
  });
});
