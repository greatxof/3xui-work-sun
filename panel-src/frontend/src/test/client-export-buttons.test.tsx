import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';

import ClientInfoModal from '@/pages/clients/ClientInfoModal';
import ClientQrModal from '@/pages/clients/ClientQrModal';
import InboundInfoModal from '@/pages/inbounds/info/InboundInfoModal';
import { DBInbound } from '@/models/dbinbound';
import { FileManager, HttpUtil, Wireguard } from '@/utils';
import type { ClientRecord, InboundOption } from '@/hooks/useClients';
import { renderWithProviders } from './test-utils';

const WG_KEYS = Wireguard.generateKeypair();
const PEER_KEYS = Wireguard.generateKeypair();

const WG_INBOUND: InboundOption = {
  id: 4,
  tag: 'WIREGUARD',
  remark: 'WG Server',
  protocol: 'wireguard',
  port: 51820,
  listen: '',
  address: '198.51.100.1',
  enable: true,
  wgPublicKey: WG_KEYS.publicKey,
  wgDns: '1.1.1.1',
  wgMtu: 1420,
  shareAddrStrategy: 'custom',
  shareAddr: 'vpn.example.test',
};

const OVPN_INBOUND: InboundOption = {
  id: 8,
  tag: 'in-41194-udp',
  remark: 'OpenVPN Server',
  protocol: 'openvpn',
  port: 41194,
  listen: '',
  address: '198.51.100.1',
  enable: true,
  shareAddrStrategy: 'custom',
  shareAddr: 'vpn.example.test',
};

const VLESS_INBOUND: InboundOption = {
  id: 1,
  tag: 'VLESS-1',
  remark: 'VLESS Server',
  protocol: 'vless',
  port: 8443,
  listen: '',
  address: '198.51.100.1',
  enable: true,
};

function makeClient(overrides: Partial<ClientRecord> = {}): ClientRecord {
  return {
    id: 1,
    uuid: 'uuid-1',
    email: 'starter-wireguard',
    subId: 'sub-token-1',
    enable: true,
    totalGB: 0,
    expiryTime: 0,
    limitIp: 0,
    inboundIds: [4],
    privateKey: PEER_KEYS.privateKey,
    publicKey: PEER_KEYS.publicKey,
    allowedIPs: '10.89.8.2/32',
    keepAlive: 25,
    ...overrides,
  };
}

describe('Client MikroTik .rsc and OpenVPN Split export buttons', () => {
  const originalBasePath = window.X_UI_BASE_PATH;
  let downloadSpy: ReturnType<typeof vi.spyOn> | null = null;

  afterEach(() => {
    window.X_UI_BASE_PATH = originalBasePath;
    downloadSpy?.mockRestore();
    downloadSpy = null;
    vi.mocked(HttpUtil.get).mockReset();
    vi.unstubAllGlobals();
  });

  it('renders MikroTik .rsc (Split/Full) in ClientQrModal and ClientInfoModal with webBasePath and ASCII filenames', async () => {
    window.X_UI_BASE_PATH = '/secret-panel/';
    vi.mocked(HttpUtil.get).mockResolvedValue({ success: true, msg: '', obj: [] });
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      text: async () => '/interface wireguard add name=wg-vpn-4',
    });
    vi.stubGlobal('fetch', fetchMock);
    downloadSpy = vi.spyOn(FileManager, 'downloadTextFile').mockImplementation(() => {});

    const client = makeClient({ email: 'alice_wg', inboundIds: [4] });
    const inboundsById = { 4: WG_INBOUND };

    const { unmount } = renderWithProviders(
      <MemoryRouter>
        <ClientQrModal
          open
          client={client}
          inboundsById={inboundsById}
          subSettings={{
            enable: true,
            subURI: 'https://sub.example.test/sub/',
            subJsonURI: '',
            subJsonEnable: false,
          }}
          onOpenChange={() => {}}
        />
      </MemoryRouter>,
    );

    const wgHeader = await screen.findByText('WireGuard config');
    fireEvent.click(wgHeader);

    const splitBtn = await screen.findByRole('button', { name: /MikroTik \.rsc \(Split\)/ });
    const fullBtn = screen.getByRole('button', { name: /MikroTik \.rsc \(Full\)/ });

    fireEvent.click(splitBtn);
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/secret-panel/panel/api/inbounds/4/mikrotik/alice_wg?mode=split',
        { credentials: 'same-origin' },
      ),
    );
    await waitFor(() =>
      expect(downloadSpy).toHaveBeenCalledWith(
        '/interface wireguard add name=wg-vpn-4',
        'alice_wg-mikrotik-split.rsc',
      ),
    );

    fireEvent.click(fullBtn);
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/secret-panel/panel/api/inbounds/4/mikrotik/alice_wg?mode=full',
        { credentials: 'same-origin' },
      ),
    );
    await waitFor(() =>
      expect(downloadSpy).toHaveBeenCalledWith(
        '/interface wireguard add name=wg-vpn-4',
        'alice_wg-mikrotik-full.rsc',
      ),
    );
    unmount();

    renderWithProviders(
      <ClientInfoModal
        open
        client={client}
        inboundsById={inboundsById}
        isOnline={false}
        onOpenChange={() => {}}
      />,
    );
    expect(await screen.findByRole('button', { name: /MikroTik \.rsc \(Split\)/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /MikroTik \.rsc \(Full\)/ })).toBeTruthy();
  });

  it('renders Download .ovpn and Download .ovpn (Split) for OpenVPN in ClientQrModal and ClientInfoModal', async () => {
    window.X_UI_BASE_PATH = '/custom/';
    vi.mocked(HttpUtil.get).mockResolvedValue({ success: true, msg: '', obj: [] });
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      text: async () => 'client\nroute-nopull\n',
    });
    vi.stubGlobal('fetch', fetchMock);
    downloadSpy = vi.spyOn(FileManager, 'downloadTextFile').mockImplementation(() => {});

    const client = makeClient({
      email: 'ovpn-user',
      inboundIds: [8],
      privateKey: undefined,
      publicKey: undefined,
      allowedIPs: undefined,
      keepAlive: undefined,
    });
    const inboundsById = { 8: OVPN_INBOUND };

    const { unmount } = renderWithProviders(
      <MemoryRouter>
        <ClientQrModal
          open
          client={client}
          inboundsById={inboundsById}
          subSettings={{
            enable: true,
            subURI: 'https://sub.example.test/sub/',
            subJsonURI: '',
            subJsonEnable: false,
          }}
          onOpenChange={() => {}}
        />
      </MemoryRouter>,
    );

    const ovpnHeader = await screen.findByText('OpenVPN (.ovpn)');
    fireEvent.click(ovpnHeader);

    const splitOvpnBtn = await screen.findByRole('button', { name: /Download \.ovpn \(Split\)/ });
    expect(screen.getByRole('button', { name: /^Download \.ovpn$/ })).toBeTruthy();

    fireEvent.click(splitOvpnBtn);
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/custom/panel/api/inbounds/8/ovpn/ovpn-user?mode=split',
        { credentials: 'same-origin' },
      ),
    );
    await waitFor(() =>
      expect(downloadSpy).toHaveBeenCalledWith('client\nroute-nopull\n', 'ovpn-user-split.ovpn'),
    );
    unmount();

    renderWithProviders(
      <ClientInfoModal
        open
        client={client}
        inboundsById={inboundsById}
        isOnline={false}
        onOpenChange={() => {}}
      />,
    );
    expect(await screen.findByRole('button', { name: /Download \.ovpn \(Split\)/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /^Download \.ovpn$/ })).toBeTruthy();
  });

  it('renders export buttons in InboundInfoModal for WireGuard and OpenVPN, and hides them for VLESS', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({ success: true, msg: '', obj: [] });

    const wgDb = new DBInbound({
      id: 4,
      port: 51820,
      protocol: 'wireguard',
      remark: 'WG',
      enable: true,
      settings: {
        secretKey: WG_KEYS.privateKey,
        peers: [
          {
            privateKey: PEER_KEYS.privateKey,
            publicKey: PEER_KEYS.publicKey,
            allowedIPs: ['10.89.8.2/32'],
          },
        ],
        clients: [
          {
            email: 'wg-peer-1',
            privateKey: PEER_KEYS.privateKey,
            publicKey: PEER_KEYS.publicKey,
            allowedIPs: ['10.89.8.2/32'],
          },
        ],
        mtu: 1420,
        noKernelTun: true,
      },
      streamSettings: {},
      sniffing: { enabled: true },
    });

    const { unmount } = renderWithProviders(
      <InboundInfoModal open onClose={() => {}} dbInbound={wgDb} clientIndex={0} />,
    );
    expect(await screen.findByRole('button', { name: /MikroTik \.rsc \(Split\)/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /MikroTik \.rsc \(Full\)/ })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Download \.ovpn/ })).toBeNull();
    unmount();

    const vlessClient = makeClient({
      email: 'vless-user',
      inboundIds: [1],
      privateKey: undefined,
      publicKey: undefined,
      allowedIPs: undefined,
      keepAlive: undefined,
    });
    renderWithProviders(
      <MemoryRouter>
        <ClientQrModal
          open
          client={vlessClient}
          inboundsById={{ 1: VLESS_INBOUND }}
          onOpenChange={() => {}}
        />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: /MikroTik/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Download \.ovpn/ })).toBeNull();
  });
});
