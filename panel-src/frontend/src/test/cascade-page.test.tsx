import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import CascadePage from '@/pages/cascade/CascadePage';
import type { CascadeStatus } from '@/pages/cascade/types';
import { HttpUtil } from '@/utils';
import { renderWithProviders } from './test-utils';

const STANDALONE_STATUS: CascadeStatus = {
  enabled: false,
  mode: 'standalone',
  hasSavedExit: false,
  failClosed: true,
  xrayTrunks: [],
  trustTunnelSuite: [],
  nginxActive: true,
  nginxStreamSynced: true,
  nftablesRequired: false,
  nftablesActive: false,
  trustTunnelProfileCount: 0,
  canExportDeBundle: true,
  ruDirectDomains: ['ru', 'gosuslugi.ru', 'sberbank.com'],
  ruDirectCidrs: ['10.0.0.0/8', '192.168.0.0/16'],
  xrayRunning: true,
};

const ACTIVE_CASCADE_STATUS: CascadeStatus = {
  ...STANDALONE_STATUS,
  enabled: true,
  mode: 'cascade',
  hasSavedExit: true,
  ipFamily: 'ipv4',
  resolvedExitAddress: '203.0.113.20',
  exitDomain: 'de.example.com',
  ttPreset: 'ru-direct',
  canExportDeBundle: false,
  trustTunnelProfileCount: 2,
  xrayTrunks: [
    {
      id: 'xhttp-primary',
      kind: 'vless-reality-xhttp',
      port: 443,
      serverName: 'de.example.com',
      outboundTag: 'de-exit-xhttp',
      alive: true,
      delayMs: 38,
    },
  ],
  trustTunnelSuite: [
    {
      tag: 'TT-MUX443-H2',
      listenPort: 19445,
      externalPort: 443,
      isMux443: true,
      customSni: 'tt.de.example.com',
      upstreamProtocol: 'http2',
      tlsProfile: 'chrome',
    },
  ],
};

describe('CascadePage', () => {
  afterEach(() => {
    vi.mocked(HttpUtil.get).mockReset();
    vi.mocked(HttpUtil.post).mockReset();
  });

  it('renders standalone status, RU bypass list, and allows dry-run + apply with buffer cleanup', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({
      success: true,
      msg: '',
      obj: STANDALONE_STATUS,
    });
    vi.mocked(HttpUtil.post)
      .mockResolvedValueOnce({
        success: true,
        msg: '',
        obj: {
          status: 'DRY_RUN_OK',
          mode: 'cascade',
          ipFamily: 'ipv4',
          resolvedExitAddress: '203.0.113.20',
          exitDomain: 'de.example.com',
          xrayTrunks: ['vless-reality-xhttp'],
          failClosed: true,
          ttPreset: 'ru-direct',
          trustTunnelRelayed: [],
        },
      })
      .mockResolvedValueOnce({
        success: true,
        msg: '',
        obj: ACTIVE_CASCADE_STATUS,
      });

    renderWithProviders(<CascadePage />);

    expect(await screen.findByText('gosuslugi.ru')).toBeTruthy();

    // Switch input mode to Paste JSON
    fireEvent.click(screen.getByText(/Paste JSON/i));
    const textarea = await screen.findByRole('textbox');
    const sampleJson = '{"schemaVersion":"cascade-bundle-v1","exitNode":{"domain":"de.example.com","ipv4":"203.0.113.20"},"xrayTrunks":[{}]}';
    fireEvent.change(textarea, { target: { value: sampleJson } });

    // Dry-run check
    fireEvent.click(screen.getByRole('button', { name: /Validate Bundle/i }));
    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/dry-run',
        { bundle: sampleJson, ipFamily: 'ipv4', ttPreset: 'ru-direct' },
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );

    // Apply cascade and verify secret buffer is cleared immediately
    fireEvent.click(screen.getByRole('button', { name: /Apply Cascade/i }));
    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/set-exit',
        { bundle: sampleJson, ipFamily: 'ipv4', ttPreset: 'ru-direct' },
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );

    await waitFor(() => {
      expect((textarea as HTMLTextAreaElement).value).toBe('');
    });
    expect((await screen.findAllByText(/de\.example\.com \(203\.0\.113\.20\)/)).length).toBeGreaterThan(0);
  });

  it('switches mode and disables cascade with purgeState confirmation', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({
      success: true,
      msg: '',
      obj: ACTIVE_CASCADE_STATUS,
    });
    vi.mocked(HttpUtil.post)
      .mockResolvedValueOnce({
        success: true,
        msg: '',
        obj: { ...ACTIVE_CASCADE_STATUS, mode: 'direct' },
      })
      .mockResolvedValueOnce({
        success: true,
        msg: '',
        obj: STANDALONE_STATUS,
      });

    renderWithProviders(<CascadePage />);

    // Observatory RTT badge renders for active trunk
    expect(await screen.findByText(/38 ms/)).toBeTruthy();

    // Switch mode to Direct
    fireEvent.click(screen.getByText(/Direct \(RU Bypass\)/i));
    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/mode',
        { mode: 'direct' },
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );

    // Open Disable modal, tick purgeState, confirm
    fireEvent.click(screen.getByRole('button', { name: /Disable Cascade/i }));
    const checkbox = await screen.findByRole('checkbox');
    fireEvent.click(checkbox);

    const disableButtons = screen.getAllByRole('button', { name: /Disable Cascade/i });
    fireEvent.click(disableButtons[disableButtons.length - 1]);

    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/disable',
        { purgeState: true },
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );
  });
});
