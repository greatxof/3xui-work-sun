import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import InboundFormModal from '@/pages/inbounds/form/InboundFormModal';
import { DBInbound } from '@/models/dbinbound';
import { HttpUtil, Wireguard } from '@/utils';
import { renderWithProviders } from './test-utils';

describe('InboundFormModal sniffing defaults and WireGuard edit preservation', () => {
  afterEach(() => {
    vi.mocked(HttpUtil.post).mockReset();
  });

  it('defaults sniffing to enabled with http/tls/quic and routeOnly=true when creating a new Xray inbound', async () => {
    const post = vi.mocked(HttpUtil.post).mockResolvedValue({ success: true, msg: '', obj: { id: 1 } });

    renderWithProviders(
      <InboundFormModal
        open
        mode="add"
        dbInbound={null}
        dbInbounds={[]}
        availableNodes={[]}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );

    const saveBtn = document.querySelector('.ant-modal-footer .ant-btn-primary') as HTMLElement;
    fireEvent.click(saveBtn);

    await waitFor(() =>
      expect(post.mock.calls.some(([url]) => url === '/panel/api/inbounds/add')).toBe(true),
    );
    const payload = post.mock.calls.find(([url]) => url === '/panel/api/inbounds/add')![1] as {
      sniffing: string;
    };
    expect(JSON.parse(payload.sniffing)).toEqual({
      enabled: true,
      destOverride: ['http', 'tls', 'quic'],
      routeOnly: true,
    });
  });

  it('shows Sniffing tab for WireGuard and preserves sniffing.enabled=true on edit save', async () => {
    const post = vi.mocked(HttpUtil.post).mockResolvedValue({ success: true, msg: '', obj: { id: 4 } });
    const kp = Wireguard.generateKeypair();
    const wgInbound = new DBInbound({
      id: 4,
      port: 51820,
      listen: '',
      protocol: 'wireguard',
      remark: 'wg-node',
      enable: true,
      settings: {
        secretKey: kp.privateKey,
        peers: [],
        mtu: 1420,
        noKernelTun: true,
        subnetIp: '10.89.8.0',
        subnetCidr: 24,
      },
      streamSettings: { security: 'none' },
      sniffing: {
        enabled: true,
        destOverride: ['http', 'tls', 'quic'],
        metadataOnly: false,
        routeOnly: true,
      },
      nodeId: null,
      shareAddrStrategy: 'listen',
      shareAddr: '',
    });

    renderWithProviders(
      <InboundFormModal
        open
        mode="edit"
        dbInbound={wgInbound}
        dbInbounds={[wgInbound]}
        availableNodes={[]}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );

    expect(screen.getByRole('tab', { name: /Sniffing/i })).toBeTruthy();

    const saveBtn = document.querySelector('.ant-modal-footer .ant-btn-primary') as HTMLElement;
    fireEvent.click(saveBtn);

    await waitFor(() =>
      expect(post.mock.calls.some(([url]) => url === '/panel/api/inbounds/update/4')).toBe(true),
    );
    const payload = post.mock.calls.find(([url]) => url === '/panel/api/inbounds/update/4')![1] as {
      sniffing: string;
    };
    expect(JSON.parse(payload.sniffing)).toEqual({
      enabled: true,
      destOverride: ['http', 'tls', 'quic'],
      routeOnly: true,
    });
  });
});
