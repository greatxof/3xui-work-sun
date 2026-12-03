import { describe, expect, it } from 'vitest';

import { inboundFromDb } from '@/lib/xray/inbound-from-db';
import {
  formValuesToWirePayload,
  rawInboundToFormValues,
  type RawInboundRow,
} from '@/lib/xray/inbound-form-adapter';
import { normalizeXhttpForWire, type StreamWireSide } from '@/lib/xray/stream-wire-normalize';
import { InboundFormSchema } from '@/schemas/forms/inbound-form';
import { XHttpStreamSettingsSchema } from '@/schemas/protocols/stream/xhttp';

const DEFAULT_H2FLOW = {
  enabled: true,
  maxStreamReceiveWindow: 6291456,
  maxConnectionReceiveWindow: 16777216,
  maxConnectionSendWindow: 4194304,
  queueCuts: true,
};

const DEFAULT_XMUX = {
  maxConcurrency: '16-32',
  maxConnections: 0,
  cMaxReuseTimes: 0,
  hMaxRequestTimes: '600-900',
  hMaxReusableSecs: '1800-3000',
  hKeepAlivePeriod: 0,
};

describe('XHttpStreamSettingsSchema h2Flow preservation', () => {
  it('preserves full DEFAULT_H2FLOW object and string muxKeepAlive* fields', () => {
    const out = XHttpStreamSettingsSchema.parse({
      path: '/assets/stream-0123456789ab/',
      host: 'vpn.example.com',
      mode: 'stream-up',
      h2Flow: DEFAULT_H2FLOW,
      muxKeepAliveSecs: '25-45',
      muxKeepAliveBytes: '64-256',
    }) as Record<string, unknown>;

    expect(out.h2Flow).toEqual(DEFAULT_H2FLOW);
    expect(out.muxKeepAliveSecs).toBe('25-45');
    expect(out.muxKeepAliveBytes).toBe('64-256');
  });

  it('preserves partial h2Flow object without injecting absent window keys', () => {
    const out = XHttpStreamSettingsSchema.parse({
      h2Flow: { enabled: true },
    }) as Record<string, unknown>;

    expect(out.h2Flow).toEqual({ enabled: true });
    const h2Flow = out.h2Flow as Record<string, unknown>;
    expect('maxStreamReceiveWindow' in h2Flow).toBe(false);
    expect('maxConnectionReceiveWindow' in h2Flow).toBe(false);
    expect('maxConnectionSendWindow' in h2Flow).toBe(false);
    expect('queueCuts' in h2Flow).toBe(false);
  });

  it('preserves extra unknown keys on h2Flow object via .loose()', () => {
    const out = XHttpStreamSettingsSchema.parse({
      h2Flow: {
        enabled: true,
        customGovernor: 'adaptive',
        experimentalWindow: 131072,
      },
    }) as Record<string, unknown>;

    expect(out.h2Flow).toEqual({
      enabled: true,
      customGovernor: 'adaptive',
      experimentalWindow: 131072,
    });
  });

  it('accepts -1 and 0 integer window sizes in h2Flow object', () => {
    const out = XHttpStreamSettingsSchema.parse({
      h2Flow: {
        enabled: true,
        maxStreamReceiveWindow: 0,
        maxConnectionReceiveWindow: 0,
        maxConnectionSendWindow: -1,
        queueCuts: false,
      },
    }) as Record<string, unknown>;

    expect(out.h2Flow).toEqual({
      enabled: true,
      maxStreamReceiveWindow: 0,
      maxConnectionReceiveWindow: 0,
      maxConnectionSendWindow: -1,
      queueCuts: false,
    });
  });

  it('keeps legacy primitive h2Flow values and numeric muxKeepAlive* fields', () => {
    for (const h2Flow of [true, false, 'enabled', 1]) {
      const out = XHttpStreamSettingsSchema.parse({
        path: '/assets/stream-0123456789ab/',
        h2Flow,
        muxKeepAliveSecs: 20,
        muxKeepAliveBytes: '1024',
      }) as Record<string, unknown>;
      expect(out.h2Flow).toBe(h2Flow);
      expect(out.muxKeepAliveSecs).toBe(20);
      expect(out.muxKeepAliveBytes).toBe('1024');
    }

    const numericOut = XHttpStreamSettingsSchema.parse({
      muxKeepAliveSecs: '25-45',
      muxKeepAliveBytes: 256,
    }) as Record<string, unknown>;
    expect(numericOut.muxKeepAliveSecs).toBe('25-45');
    expect(numericOut.muxKeepAliveBytes).toBe(256);
  });

  it('strips explicit null values for h2Flow and muxKeepAlive* without failing parse', () => {
    const parsed = XHttpStreamSettingsSchema.safeParse({
      path: '/assets/stream-0123456789ab/',
      h2Flow: null,
      muxKeepAliveSecs: null,
      muxKeepAliveBytes: null,
    });
    expect(parsed.success).toBe(true);
    if (!parsed.success) throw parsed.error;

    const out = parsed.data as Record<string, unknown>;
    expect('h2Flow' in out).toBe(false);
    expect('muxKeepAliveSecs' in out).toBe(false);
    expect('muxKeepAliveBytes' in out).toBe(false);
  });

  it('does not inject h2Flow or muxKeepAlive* keys when absent', () => {
    const out = XHttpStreamSettingsSchema.parse({}) as Record<string, unknown>;
    expect('h2Flow' in out).toBe(false);
    expect('muxKeepAliveSecs' in out).toBe(false);
    expect('muxKeepAliveBytes' in out).toBe(false);
  });
});

describe('normalizeXhttpForWire h2Flow preservation', () => {
  const modes = ['auto', 'stream-up', 'packet-up', 'stream-one'] as const;
  const sides: StreamWireSide[] = ['inbound', 'outbound'];

  for (const side of sides) {
    for (const mode of modes) {
      it(`preserves h2Flow object and muxKeepAlive* for ${side} mode=${mode}`, () => {
        const out = normalizeXhttpForWire(
          {
            path: '/assets/stream-0123456789ab/',
            host: 'vpn.example.com',
            mode,
            h2Flow: DEFAULT_H2FLOW,
            muxKeepAliveSecs: '25-45',
            muxKeepAliveBytes: '64-256',
          },
          side,
        );
        expect(out.h2Flow).toEqual(DEFAULT_H2FLOW);
        expect(out.muxKeepAliveSecs).toBe('25-45');
        expect(out.muxKeepAliveBytes).toBe('64-256');
      });
    }
  }

  it('drops empty string and null h2Flow/muxKeepAlive* while keeping false and 0', () => {
    const dropped = normalizeXhttpForWire(
      {
        mode: 'stream-up',
        h2Flow: '',
        muxKeepAliveSecs: '',
        muxKeepAliveBytes: null,
      },
      'inbound',
    );
    expect('h2Flow' in dropped).toBe(false);
    expect('muxKeepAliveSecs' in dropped).toBe(false);
    expect('muxKeepAliveBytes' in dropped).toBe(false);

    const preserved = normalizeXhttpForWire(
      {
        mode: 'stream-up',
        h2Flow: false,
        muxKeepAliveSecs: 0,
        muxKeepAliveBytes: 0,
      },
      'outbound',
    );
    expect(preserved.h2Flow).toBe(false);
    expect(preserved.muxKeepAliveSecs).toBe(0);
    expect(preserved.muxKeepAliveBytes).toBe(0);
  });
});

describe('h2Flow full inbound adapter and inboundFromDb round-trip', () => {
  const h2FlowRow: RawInboundRow = {
    port: 8443,
    listen: '127.0.0.1',
    protocol: 'vless',
    tag: 'VLESS-XHTTP-H2FLOW',
    remark: 'xhttp-reality-encryption-xtls-h2Flow',
    enable: true,
    expiryTime: 0,
    up: 0,
    down: 0,
    total: 0,
    trafficReset: 'never',
    trafficResetDay: 1,
    lastTrafficResetTime: 0,
    nodeId: null,
    shareAddrStrategy: 'custom',
    shareAddr: 'vpn.example.com',
    subSortIndex: 2,
    excludeFromSub: false,
    disableFlow: true,
    settings: JSON.stringify({
      clients: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          email: 'user@example.com',
          flow: '',
          limitIp: 0,
          totalGB: 0,
          expiryTime: 0,
          enable: true,
          tgId: '',
          subId: 'sub123456',
          reset: 0,
        },
      ],
      decryption: 'mlkem768x25519plus.native.0rtt.test-decryption-key',
      encryption: 'mlkem768x25519plus.native.0rtt.test-encryption-key',
      fallbacks: [],
    }),
    streamSettings: JSON.stringify({
      network: 'xhttp',
      security: 'reality',
      xhttpSettings: {
        path: '/assets/stream-0123456789ab/',
        host: 'vpn.example.com',
        mode: 'stream-up',
        xPaddingBytes: '100-1000',
        scStreamUpServerSecs: '20-80',
        xmux: {
          maxConcurrency: '16-32',
          hMaxRequestTimes: '600-900',
          hMaxReusableSecs: '1800-3000',
          hKeepAlivePeriod: 0,
        },
        h2Flow: DEFAULT_H2FLOW,
        muxKeepAliveSecs: '25-45',
        muxKeepAliveBytes: '64-256',
      },
      realitySettings: {
        show: false,
        xver: 1,
        target: '127.0.0.1:19444',
        serverNames: ['vpn.example.com'],
        privateKey: 'test-reality-private-key',
        shortIds: ['0123456789ab'],
        settings: {
          publicKey: 'test-reality-public-key',
          fingerprint: 'chrome',
          spiderX: '/',
        },
      },
      finalmask: {
        tcp: [
          {
            type: 'fragment',
            settings: {
              packets: 'tlshello',
              lengths: ['6-98'],
              delays: ['1-5'],
            },
          },
        ],
      },
    }),
    sniffing: JSON.stringify({
      enabled: true,
      destOverride: ['http', 'tls', 'quic'],
    }),
  };

  it('round-trips rawInboundToFormValues -> InboundFormSchema.parse -> formValuesToWirePayload -> rawInboundToFormValues', () => {
    const formValues = rawInboundToFormValues(h2FlowRow);
    const parsed = InboundFormSchema.parse(formValues);
    const wire = formValuesToWirePayload(parsed, { omitClients: true });

    expect(wire.disableFlow).toBe(true);
    const wireSettings = JSON.parse(wire.settings) as Record<string, unknown>;
    expect(wireSettings.decryption).toBe('mlkem768x25519plus.native.0rtt.test-decryption-key');
    expect(wireSettings.encryption).toBe('mlkem768x25519plus.native.0rtt.test-encryption-key');
    expect(wireSettings).not.toHaveProperty('clients');

    const wireStream = JSON.parse(wire.streamSettings) as {
      network: string;
      security: string;
      xhttpSettings: Record<string, unknown>;
      finalmask?: { tcp?: unknown[] };
    };
    expect(wireStream.network).toBe('xhttp');
    expect(wireStream.security).toBe('reality');
    expect(wireStream.xhttpSettings.path).toBe('/assets/stream-0123456789ab/');
    expect(wireStream.xhttpSettings.mode).toBe('stream-up');
    expect(wireStream.xhttpSettings.h2Flow).toEqual(DEFAULT_H2FLOW);
    expect(wireStream.xhttpSettings.muxKeepAliveSecs).toBe('25-45');
    expect(wireStream.xhttpSettings.muxKeepAliveBytes).toBe('64-256');
    expect(wireStream.xhttpSettings.xmux).toMatchObject({
      maxConcurrency: '16-32',
      hMaxRequestTimes: '600-900',
      hMaxReusableSecs: '1800-3000',
      hKeepAlivePeriod: 0,
    });
    expect(wireStream.finalmask?.tcp).toEqual([
      {
        type: 'fragment',
        settings: {
          packets: 'tlshello',
          lengths: ['6-98'],
          delays: ['1-5'],
        },
      },
    ]);

    const reloaded = rawInboundToFormValues({
      ...h2FlowRow,
      settings: wire.settings,
      streamSettings: wire.streamSettings,
      sniffing: wire.sniffing,
    });
    const reloadedXhttp = (reloaded.streamSettings as unknown as { xhttpSettings: Record<string, unknown> })
      .xhttpSettings;
    expect(reloadedXhttp.h2Flow).toEqual(DEFAULT_H2FLOW);
    expect(reloadedXhttp.muxKeepAliveSecs).toBe('25-45');
    expect(reloadedXhttp.muxKeepAliveBytes).toBe('64-256');
    expect(reloadedXhttp.xmux).toEqual(DEFAULT_XMUX);
  });

  it('inboundFromDb preserves xhttpSettings with h2Flow object without wiping to defaults', () => {
    const inbound = inboundFromDb({
      port: 8443,
      listen: '127.0.0.1',
      protocol: 'vless',
      tag: 'VLESS-XHTTP-H2FLOW',
      remark: 'h2flow-db',
      settings: h2FlowRow.settings,
      streamSettings: h2FlowRow.streamSettings,
      sniffing: h2FlowRow.sniffing,
    });

    const stream = inbound.streamSettings as unknown as {
      xhttpSettings: Record<string, unknown>;
    };
    expect(stream.xhttpSettings.path).toBe('/assets/stream-0123456789ab/');
    expect(stream.xhttpSettings.mode).toBe('stream-up');
    expect(stream.xhttpSettings.h2Flow).toEqual(DEFAULT_H2FLOW);
    expect(stream.xhttpSettings.muxKeepAliveSecs).toBe('25-45');
    expect(stream.xhttpSettings.muxKeepAliveBytes).toBe('64-256');
    expect(stream.xhttpSettings.xmux).toEqual(DEFAULT_XMUX);
  });
});
