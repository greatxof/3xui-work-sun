import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Form } from 'antd';
import { FormProvider, useForm } from 'react-hook-form';

import {
  DEFAULT_TRUSTTUNNEL_DNS,
  TrustTunnelInboundSettingsSchema,
  generateTrustTunnelAuthKey,
  generateTrustTunnelPrefixMask,
  resolveTrustTunnelTlsAuthType,
} from '@/schemas/protocols/inbound/trusttunnel';
import TrustTunnelFields from '@/pages/inbounds/form/protocols/trusttunnel';
import { Protocols } from '@/schemas/primitives/protocol';
import { composeInboundTag } from '@/lib/xray/inbound-tag';
import { TrustTunnelExportButtons } from '@/components/clients/ClientExportButtons';
import {
  buildTrustTunnelFileName,
  buildTrustTunnelPanelExportUrl,
} from '@/pages/clients/tunnelExport';

function TrustTunnelFieldsHarness(props: { initialSettings?: Record<string, unknown> }) {
  const methods = useForm({
    defaultValues: {
      settings: {
        hostname: 'vpn.example.com',
        upstreamProtocol: 'http2',
        listenProtocolsMode: 'both',
        tlsProfile: 'chrome',
        tlsMode: 'auto',
        tlsAuthType: 'none',
        clientRandomPrefix: '',
        clientRandomAuthKey: '',
        antiDpi: true,
        hasIpv6: true,
        quicUdpPayloadSize: 1350,
        quicEnableEarlyData: true,
        quicAllowActiveMigration: false,
        dns: [...DEFAULT_TRUSTTUNNEL_DNS],
        ...(props.initialSettings || {}),
      },
    },
  });
  return (
    <FormProvider {...methods}>
      <Form layout="vertical">
        <TrustTunnelFields />
      </Form>
    </FormProvider>
  );
}

describe('TrustTunnel frontend integration', () => {
  it('parses TrustTunnel inbound settings with safe defaults and multiline DNS', () => {
    const parsed = TrustTunnelInboundSettingsSchema.parse({
      dns: '1.1.1.1\n8.8.8.8, 46.243.231.30',
      clients: [
        {
          email: 'starter-trusttunnel',
          subId: 'subtt01',
          tlsAuthType: 'client_random_auth_key',
          clientRandomAuthKey: '00112233445566778899aabbccddeeff',
        },
      ],
    });
    expect(Protocols.TRUSTTUNNEL).toBe('trusttunnel');
    expect(parsed.upstreamProtocol).toBe('http2');
    expect(parsed.listenProtocolsMode).toBe('both');
    expect(parsed.tlsProfile).toBe('chrome');
    expect(parsed.antiDpi).toBe(false);
    expect(parsed.hasIpv6).toBe(true);
    expect(parsed.tlsMode).toBe('auto');
    expect(parsed.quicUdpPayloadSize).toBe(1350);
    expect(parsed.quicEnableEarlyData).toBe(true);
    expect(parsed.quicAllowActiveMigration).toBe(false);
    expect(parsed.dns).toEqual(['1.1.1.1', '8.8.8.8', '46.243.231.30']);
    expect(parsed.clients).toHaveLength(1);
    expect(parsed.clients[0].email).toBe('starter-trusttunnel');
    expect(parsed.clients[0].tlsAuthType).toBe('client_random_auth_key');
  });

  it('generates valid hex auth keys, prefix masks, and resolves backward-compatible tlsAuthType', () => {
    const authKey = generateTrustTunnelAuthKey();
    expect(authKey).toMatch(/^[0-9a-f]{32}$/);
    const prefixMask = generateTrustTunnelPrefixMask();
    expect(prefixMask).toMatch(/^[0-9a-f]{16}\/0f0f0f0f0f0f0f0f$/);

    expect(resolveTrustTunnelTlsAuthType(undefined, undefined, authKey)).toBe(
      'client_random_auth_key',
    );
    expect(resolveTrustTunnelTlsAuthType(undefined, prefixMask, undefined)).toBe('client_random');
    expect(resolveTrustTunnelTlsAuthType('none', prefixMask, authKey)).toBe('none');
  });

  it('renders TrustTunnelFields Advanced controls and generates TLS auth keys', async () => {
    const user = userEvent.setup();
    render(
      <TrustTunnelFieldsHarness
        initialSettings={{
          tlsAuthType: 'client_random_auth_key',
          tlsMode: 'custom-pem',
        }}
      />,
    );

    expect(screen.getByText('Server Listener Mode')).toBeTruthy();
    expect(screen.getByText('TLS Authentication Type')).toBeTruthy();
    expect(screen.getByText('Certificate PEM')).toBeTruthy();
    expect(screen.getByText('Private Key PEM')).toBeTruthy();

    const genBtn = screen.getByRole('button', { name: /Generate/i });
    await user.click(genBtn);
    const keyInput = screen.getByPlaceholderText(
      '00112233445566778899aabbccddeeff',
    ) as HTMLInputElement;
    expect(keyInput.value).toMatch(/^[0-9a-f]{32}$/);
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
