import type { ReactNode } from 'react';
import { act, renderHook, waitFor } from '@testing-library/react';
import { QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it } from 'vitest';

import { keys } from '@/api/queryKeys';
import { useInbounds } from '@/pages/inbounds/useInbounds';

import { makeTestQueryClient } from './test-utils';

function seedInbounds() {
  const rows = [1, 2].map((id) => ({
    id,
    protocol: 'vless',
    tag: `in-${id}`,
    enable: true,
    up: 10,
    down: 20,
    total: 0,
    expiryTime: 0,
    settings: JSON.stringify({ clients: [{ email: `c${id}@x`, enable: true }] }),
    clientStats: [
      { email: `c${id}@x`, up: 1, down: 2, total: 0, expiryTime: 0, enable: true, inboundId: id },
    ],
  }));
  const queryClient = makeTestQueryClient();
  queryClient.setQueryData(keys.inbounds.slim(), rows);
  queryClient.setQueryData(keys.clients.onlines(), []);
  queryClient.setQueryData(keys.clients.onlinesByGuid(), {});
  queryClient.setQueryData(keys.clients.activeInbounds(), {});
  queryClient.setQueryData(keys.clients.lastOnline(), {});
  queryClient.setQueryData(keys.settings.defaults(), {});
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
  return { rows, wrapper };
}

async function renderInbounds() {
  const { rows, wrapper } = seedInbounds();
  const hook = renderHook(() => useInbounds(), { wrapper });
  await waitFor(() => expect(hook.result.current.dbInbounds).toHaveLength(2));
  return { rows, result: hook.result };
}

// Every client_stats push carries all inbounds' totals, so rebuilding a row whether or
// not its numbers moved re-ran the client rollup and the whole table on each push.
describe('inbound websocket merges keep unchanged state', () => {
  it('keeps rows and the client rollup when a client_stats push changes nothing', async () => {
    const { rows, result } = await renderInbounds();
    const before = result.current.dbInbounds;
    const rollup = result.current.clientCount;

    act(() =>
      result.current.applyClientStatsEvent({
        inbounds: rows.map((r) => ({
          id: r.id,
          up: r.up,
          down: r.down,
          total: r.total,
          enable: r.enable,
        })),
        clients: [{ email: 'c1@x', up: 1, down: 2, total: 0, expiryTime: 0, enable: true }],
      }),
    );

    expect(result.current.dbInbounds).toBe(before);
    expect(result.current.clientCount).toBe(rollup);
  });

  it('still rebuilds exactly the rows whose numbers moved', async () => {
    const { result } = await renderInbounds();
    const before = result.current.dbInbounds;

    act(() =>
      result.current.applyClientStatsEvent({
        inbounds: [
          { id: 1, up: 99, down: 20, total: 0, enable: true },
          { id: 2, up: 10, down: 20, total: 0, enable: true },
        ],
        clients: [{ email: 'c2@x', up: 5, down: 2, total: 0, expiryTime: 0, enable: true }],
      }),
    );

    const [first, second] = result.current.dbInbounds;
    expect(first).not.toBe(before[0]);
    expect(first.up).toBe(99);
    expect(second).not.toBe(before[1]);
    expect(second.clientStats?.[0]?.up).toBe(5);
  });

  it('keeps the client rollup when a traffic push repeats the same online sets', async () => {
    const { result } = await renderInbounds();
    const push = () =>
      result.current.applyTrafficEvent({
        onlineClients: ['c1@x'],
        onlineByGuid: { 'node:1': ['c1@x'] },
        activeInbounds: { 'node:1': ['in-1'] },
      });
    act(push);
    const rollup = result.current.clientCount;

    act(push);

    expect(result.current.clientCount).toBe(rollup);
  });

  it('tracks OpenVPN client rollups and keeps OpenVPN/AmneziaWG live speeds isolated from Xray polls', async () => {
    const rows = [
      {
        id: 1,
        protocol: 'vless',
        tag: 'in-vless',
        enable: true,
        up: 0,
        down: 0,
        total: 0,
        expiryTime: 0,
        settings: JSON.stringify({ clients: [{ email: 'starter', enable: true }] }),
        clientStats: [{ email: 'starter', up: 0, down: 0, total: 0, expiryTime: 0, enable: true, inboundId: 1 }],
      },
      {
        id: 2,
        protocol: 'amneziawg',
        tag: 'awg-51820',
        enable: true,
        up: 0,
        down: 0,
        total: 0,
        expiryTime: 0,
        settings: JSON.stringify({ clients: [{ email: 'starter', enable: true }] }),
        clientStats: [{ email: 'starter', up: 0, down: 0, total: 0, expiryTime: 0, enable: true, inboundId: 2 }],
      },
      {
        id: 3,
        protocol: 'openvpn',
        tag: 'ovpn-41194-udp',
        enable: true,
        up: 0,
        down: 0,
        total: 0,
        expiryTime: 0,
        settings: JSON.stringify({ clients: [{ email: 'starter', enable: true }] }),
        clientStats: [{ email: 'starter', up: 0, down: 0, total: 0, expiryTime: 0, enable: true, inboundId: 3 }],
      },
    ];
    const queryClient = makeTestQueryClient();
    queryClient.setQueryData(keys.inbounds.slim(), rows);
    queryClient.setQueryData(keys.clients.onlines(), []);
    queryClient.setQueryData(keys.clients.onlinesByGuid(), {});
    queryClient.setQueryData(keys.clients.activeInbounds(), {});
    queryClient.setQueryData(keys.clients.lastOnline(), {});
    queryClient.setQueryData(keys.settings.defaults(), {});
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    );
    const { result } = renderHook(() => useInbounds(), { wrapper });
    await waitFor(() => expect(result.current.dbInbounds).toHaveLength(3));

    // OpenVPN must be tracked in clientCount rollup.
    expect(result.current.clientCount[3]?.clients).toBe(1);
    expect(result.current.clientCount[3]?.active).toEqual(['starter']);

    // OpenVPN 10s poll reports 1000 up / 2000 down => 100 / 200 B/s.
    act(() => {
      result.current.applyTrafficEvent({
        trafficSource: 'openvpn',
        trafficIntervalMs: 10_000,
        traffics: [{ Tag: 'ovpn-41194-udp', Up: 1000, Down: 2000, IsInbound: true }],
      });
    });
    expect(result.current.inboundSpeed[3]).toEqual({ up: 100, down: 200 });

    // Kernel AmneziaWG 10s poll reports 3000 up / 4000 down => 300 / 400 B/s.
    act(() => {
      result.current.applyTrafficEvent({
        trafficSource: 'amneziawg',
        trafficIntervalMs: 10_000,
        traffics: [{ Tag: 'awg-51820', Up: 3000, Down: 4000, IsInbound: true }],
      });
    });
    expect(result.current.inboundSpeed[2]).toEqual({ up: 300, down: 400 });
    expect(result.current.inboundSpeed[3]).toEqual({ up: 100, down: 200 });

    // Xray 5s poll must NOT wipe out OpenVPN or kernel AmneziaWG speeds.
    act(() => {
      result.current.applyTrafficEvent({
        traffics: [{ Tag: 'in-vless', Up: 500, Down: 1000, IsInbound: true }],
      });
    });
    expect(result.current.inboundSpeed[1]).toEqual({ up: 100, down: 200 });
    expect(result.current.inboundSpeed[2]).toEqual({ up: 300, down: 400 });
    expect(result.current.inboundSpeed[3]).toEqual({ up: 100, down: 200 });
  });
});
