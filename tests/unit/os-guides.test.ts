import { describe, expect, it } from 'vitest';
import {
  CHROME_NOTIFICATIONS_SETTINGS_URL,
  getOsGuide,
  normalizeOsPlatform,
  OS_RESOLUTION_GUIDES,
} from '../../src/shared/os-guides.js';

describe('os-guides', () => {
  it('exposes the Chrome notifications settings URL constant', () => {
    expect(CHROME_NOTIFICATIONS_SETTINGS_URL).toBe('chrome://settings/content/notifications');
  });

  it('normalizes OS platform strings across Windows, macOS, ChromeOS, Linux, and unknown values', () => {
    expect(normalizeOsPlatform('win')).toBe('win');
    expect(normalizeOsPlatform('win32')).toBe('win');
    expect(normalizeOsPlatform('Windows 11')).toBe('win');

    expect(normalizeOsPlatform('mac')).toBe('mac');
    expect(normalizeOsPlatform('darwin')).toBe('mac');
    expect(normalizeOsPlatform('macOS Sequoia')).toBe('mac');

    expect(normalizeOsPlatform('cros')).toBe('cros');
    expect(normalizeOsPlatform('ChromeOS')).toBe('cros');

    expect(normalizeOsPlatform('linux')).toBe('linux');
    expect(normalizeOsPlatform('openbsd')).toBe('other');
    expect(normalizeOsPlatform('')).toBe('other');
  });

  it('provides actionable step-by-step DND and notification guides for win, mac, and cros', () => {
    const win = getOsGuide('win');
    expect(win.os).toBe('win');
    expect(win.dndName).toContain('Focus Assist');
    expect(win.steps.some((s) => s.copyCommand === 'ms-settings:notifications')).toBe(true);
    expect(win.steps.some((s) => s.copyCommand === 'ms-settings:quiethours')).toBe(true);
    expect(win.steps.some((s) => s.copyCommand === CHROME_NOTIFICATIONS_SETTINGS_URL)).toBe(true);

    const mac = getOsGuide('mac');
    expect(mac.os).toBe('mac');
    expect(mac.dndName).toContain('Focus');
    expect(mac.steps.some((s) => s.detail.includes('Alerts'))).toBe(true);
    expect(mac.steps.some((s) => s.detail.includes('Allowed Apps'))).toBe(true);

    const cros = getOsGuide('cros');
    expect(cros.os).toBe('cros');
    expect(cros.dndName).toContain('Do Not Disturb');
    expect(cros.steps.some((s) => s.detail.includes('Do not disturb'))).toBe(true);

    expect(getOsGuide('linux')).toBe(OS_RESOLUTION_GUIDES.win);
    expect(getOsGuide('other')).toBe(OS_RESOLUTION_GUIDES.win);
  });
});
