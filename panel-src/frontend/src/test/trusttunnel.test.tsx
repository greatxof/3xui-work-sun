import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import {
  DEFAULT_TRUSTTUNNEL_DNS,
  TrustTunnelInboundSettingsSchema,
} from '@/schemas/protocols/inbound/trusttunnel';
import { Protocols } from '@/schemas/primitives/protocol';
import { composeInboundTag } from '@/lib/xray/inbound-tag';
import { TrustTunnelExportButtons } from '@/components/clients/ClientExportButtons';
import {
  buildTrustTunnelFileName,
  buildTrustTunnelPanelExportUrl,
} from '@/pages/clients/tunnelExport';

describe('TrustTunnel frontend integration', () => {
  it('parses TrustTunnel inbound settings with safe defaults', () => {
    const parsed = TrustTunnelInboundSettingsSchema.parse({
      clients: [{ email: 'starter-trusttunnel', subId: 'subtt01' }],
    });
    expect(Protocols.TRUSTTUNNEL).toBe('trusttunnel');
    expect(parsed.upstreamProtocol).toBe('http2');
    expect(parsed.tlsProfile).toBe('chrome');
    expect(parsed.antiDpi).toBe(false);
    expect(parsed.hasIpv6).toBe(true);
    expect(parsed.tlsMode).toBe('auto');
    expect(parsed.dns).toEqual([...DEFAULT_TRUSTTUNNEL_DNS]);
    expect(parsed.clients).toHaveLength(1);
    expect(parsed.clients[0].email).toBe('starter-trusttunnel');
  });

  it('derives tcpudp inbound tag for TrustTunnel (HTTP/2 TCP + HTTP/3 UDP)', () => {
    expect(
      composeInboundTag({
        port: 28443,
        nodeId: null,
        protocol: Protocols.TRUSTTUNNEL,
      }),
    ).toBe('in-28443-tcpudp');
  });

  it('builds safe panel export URLs and filenames', () => {
    expect(buildTrustTunnelPanelExportUrl(12, 'user@example.com')).toContain(
      'panel/api/inbounds/12/trusttunnel/user%40example.com',
    );
    expect(buildTrustTunnelPanelExportUrl(12, 'user@example.com', 'toml')).toContain(
      '?format=toml',
    );
    expect(buildTrustTunnelFileName('user@example.com')).toBe('user@example.com-trusttunnel.toml');
  });

  it('renders Copy tt:// and Download .toml buttons', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('hostname = "vpn.example.com"\n', {
        status: 200,
        headers: { 'Content-Type': 'application/toml' },
      }),
    );

    render(
      <TrustTunnelExportButtons inboundId={5} email="starter-trusttunnel" deepLink="tt://?AQAC" />,
    );

    expect(screen.getByRole('button', { name: /Copy tt:\/\//i })).toBeTruthy();
    const dlBtn = screen.getByRole('button', { name: /Download \.toml/i });
    expect(dlBtn).toBeTruthy();

    await user.click(dlBtn);
    expect(fetchMock).toHaveBeenCalled();
    fetchMock.mockRestore();
  });
});
