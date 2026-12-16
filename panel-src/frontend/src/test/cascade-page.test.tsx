import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';

import CascadePage from '@/pages/cascade/CascadePage';
import type { CascadeStatus } from '@/pages/cascade/types';
import { HttpUtil } from '@/utils';
import { makeTestQueryClient, renderWithProviders } from './test-utils';

const STANDALONE_STATUS: CascadeStatus = {
  enabled: false,
  mode: 'standalone',
  hasSavedExit: false,
  failClosed: true,
  xrayTrunks: [],
  trustTunnelSuite: [],
  cascadeInbounds: [],
  nginxActive: true,
  nginxStreamSynced: true,
  nginxHttpSynced: true,
  nftablesRequired: false,
  nftablesActive: false,
  trustTunnelProfileCount: 0,
  hasCascadeArtifacts: false,
  canResync: false,
  canExportExitBundle: true,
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
  exitDomain: 'exit.example.com',
  ttPreset: 'ru-direct',
  routingPreset: 'ru-direct',
  canExportExitBundle: false,
  canExportDeBundle: false,
  hasCascadeArtifacts: true,
  trustTunnelProfileCount: 1,
  cascadeInbounds: [
    {
      id: 41,
      tag: 'CASCADE-VLESS-XHTTP-TLS',
      remark: 'Cascade VLESS XHTTP TLS',
      protocol: 'vless',
      port: 19446,
      enable: true,
    },
    {
      id: 42,
      tag: 'CASCADE-TRUSTTUNNEL',
      remark: 'Cascade TrustTunnel',
      protocol: 'trusttunnel',
      port: 29443,
      enable: true,
    },
  ],
  xrayTrunks: [
    {
      id: 'xhttp-primary',
      kind: 'vless-reality-xhttp',
      port: 443,
      serverName: 'exit.example.com',
      outboundTag: 'exit-xhttp',
      alive: true,
      delayMs: 38,
    },
  ],
};

describe('CascadePage', () => {
  afterEach(() => {
    vi.mocked(HttpUtil.get).mockReset();
    vi.mocked(HttpUtil.post).mockReset();
  });

  it('mounts AppSidebar navigation and handles dry-run + apply with buffer cleanup', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({
      success: true,
      msg: '',
      obj: STANDALONE_STATUS,
    });
    vi.mocked(HttpUtil.post).mockImplementation(async (url: string) => {
      if (url === '/panel/api/cascade/dry-run') {
        return {
          success: true,
          msg: '',
          obj: {
            status: 'DRY_RUN_OK',
            mode: 'cascade',
            ipFamily: 'ipv4',
            resolvedExitAddress: '203.0.113.20',
            exitDomain: 'exit.example.com',
            xrayTrunks: ['vless-reality-xhttp'],
            failClosed: true,
            ttPreset: 'ru-direct',
            trustTunnelRelayed: [],
          },
        };
      }
      if (url === '/panel/api/cascade/set-exit') {
        return { success: true, msg: '', obj: ACTIVE_CASCADE_STATUS };
      }
      return { success: true, msg: '', obj: {} };
    });

    const queryClient = makeTestQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    renderWithProviders(
      <MemoryRouter initialEntries={['/cascade']}>
        <CascadePage />
      </MemoryRouter>,
      { queryClient },
    );

    expect(await screen.findByText('gosuslugi.ru')).toBeTruthy();
    // Sidebar navigation is mounted alongside CascadePage content
    expect(document.querySelector('.ant-layout-sider')).toBeTruthy();
    expect(screen.getAllByText(/^Cascade$/i).length).toBeGreaterThan(0);

    // Switch input mode to Paste JSON
    fireEvent.click(screen.getByText(/Paste JSON/i));
    const textarea = await screen.findByRole('textbox');
    const sampleJson =
      '{"schemaVersion":"cascade-bundle-v1","exitNode":{"domain":"exit.example.com","ipv4":"203.0.113.20"},"xrayTrunks":[{}]}';
    fireEvent.change(textarea, { target: { value: sampleJson } });

    // Dry-run check
    fireEvent.click(screen.getByRole('button', { name: /Validate Bundle/i }));
    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/dry-run',
        {
          bundle: sampleJson,
          ipFamily: 'ipv4',
          ttPreset: 'ru-direct',
          routingPreset: 'ru-direct',
          enableTrustTunnel: true,
          enableHysteria2: false,
          enableAmneziaWG: false,
        },
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );

    // Apply cascade and verify secret buffer is cleared immediately
    fireEvent.click(screen.getByRole('button', { name: /Apply Cascade/i }));
    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/set-exit',
        {
          bundle: sampleJson,
          ipFamily: 'ipv4',
          ttPreset: 'ru-direct',
          routingPreset: 'ru-direct',
          enableTrustTunnel: true,
          enableHysteria2: false,
          enableAmneziaWG: false,
        },
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );

    await waitFor(() => {
      expect((textarea as HTMLTextAreaElement).value).toBe('');
    });
    expect(
      (await screen.findAllByText(/exit\.example\.com \(203\.0\.113\.20\)/)).length,
    ).toBeGreaterThan(0);
    expect(await screen.findByText('CASCADE-TRUSTTUNNEL')).toBeTruthy();
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['inbounds', 'options'] });
  });

  it('switches mode, resyncs drift, and deletes cascade even on drift/error', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({
      success: true,
      msg: '',
      obj: {
        ...ACTIVE_CASCADE_STATUS,
        nginxStreamSynced: false,
        canResync: true,
      },
    });
    vi.mocked(HttpUtil.post).mockImplementation(async (url: string) => {
      if (url === '/panel/api/cascade/resync') {
        return {
          success: true,
          msg: '',
          obj: { ...ACTIVE_CASCADE_STATUS, nginxStreamSynced: true, canResync: false },
        };
      }
      if (url === '/panel/api/cascade/mode') {
        return { success: true, msg: '', obj: { ...ACTIVE_CASCADE_STATUS, mode: 'direct' } };
      }
      if (url === '/panel/api/cascade/delete') {
        return { success: true, msg: '', obj: STANDALONE_STATUS };
      }
      return { success: true, msg: '', obj: {} };
    });

    renderWithProviders(
      <MemoryRouter initialEntries={['/cascade']}>
        <CascadePage />
      </MemoryRouter>,
    );

    // Observatory RTT badge renders for active trunk
    expect(await screen.findByText(/38 ms/)).toBeTruthy();

    // Resync button appears on nginxStreamSynced === false
    fireEvent.click(screen.getByRole('button', { name: /Restore Sync/i }));
    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/resync',
        {},
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );

    // Switch mode to Direct
    fireEvent.click(screen.getByText(/Direct \(Bypass\)/i));
    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/mode',
        { mode: 'direct' },
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );

    // Open Delete Cascade modal and confirm
    fireEvent.click(screen.getByRole('button', { name: /^Delete Cascade$/i }));
    const confirmDeleteBtn = await screen.findByRole('button', {
      name: /Delete Cascade Completely/i,
    });
    fireEvent.click(confirmDeleteBtn);

    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith(
        '/panel/api/cascade/delete',
        {},
        { headers: { 'Content-Type': 'application/json' }, silent: true },
      ),
    );
  });
});
