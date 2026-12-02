import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import RoscomVpnSection, { type RoscomVpnStatusPayload } from '@/pages/settings/RoscomVpnSection';
import { HttpUtil } from '@/utils';
import { renderWithProviders } from './test-utils';

const BASE_PAYLOAD: RoscomVpnStatusPayload = {
  config: {
    enabled: true,
    autoSync: true,
    syncIntervalHours: 6,
    useLocalMirror: true,
    clashSmartMode: true,
    happProfile: 'default',
    incyProfile: 'default',
  },
  meta: {
    status: 'ok',
    lastSyncAt: 1796177115,
    lastSyncedAt: '2026-12-02T02:05:15Z',
    nextSyncAt: '2026-12-02T08:05:15Z',
    syncIntervalHours: 6,
    sourceRepo: 'hydraponique/roscomvpn-routing',
    files: Object.fromEntries(
      Array.from({ length: 36 }, (_, idx) => [
        `file-${idx}.mrs`,
        { name: `file-${idx}.mrs`, sha256: 'abc', size: 128, updatedAt: 1796177115 },
      ]),
    ),
  },
  lastSyncedAt: '2026-12-02T02:05:15Z',
  nextSyncAt: '2026-12-02T08:05:15Z',
  syncIntervalHours: 6,
  cachedGeo: true,
  cachedMihomo: true,
  mirrorBaseUrl: 'https://sub.example.com/sub-abc/roscomvpn/',
  happDeeplink: 'happ://routing/onadd/eyJOIjoiMSJ9',
  incyDeeplink: 'incy://routing/onadd/eyJOIjoiMSJ9',
};

describe('RoscomVpnSection', () => {
  afterEach(() => {
    vi.mocked(HttpUtil.get).mockReset();
    vi.mocked(HttpUtil.post).mockReset();
  });

  it('displays status count, lastSyncedAt timestamp, and 6h auto-sync badge', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({ success: true, msg: '', obj: BASE_PAYLOAD });

    renderWithProviders(<RoscomVpnSection mode="happ" />);

    expect(await screen.findByText('ok (36)')).toBeTruthy();
    expect(screen.getByText(/Auto-sync: every 6h/i)).toBeTruthy();
    expect(screen.getByText(/Updated:/i)).toBeTruthy();
  });

  it('shows non-blocking warning while preserving ok (36) status when lastError is present', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({
      success: true,
      msg: '',
      obj: {
        ...BASE_PAYLOAD,
        lastError: 'upstream timeout',
        meta: {
          ...BASE_PAYLOAD.meta,
          lastError: 'upstream timeout',
        },
      },
    });

    renderWithProviders(<RoscomVpnSection mode="clash" />);

    expect(await screen.findByText('ok (36)')).toBeTruthy();
    expect(screen.getByText(/cached rules remain active.*upstream timeout/i)).toBeTruthy();
  });
});
