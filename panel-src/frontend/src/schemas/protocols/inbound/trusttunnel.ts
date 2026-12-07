import { z } from 'zod';

const ipv4 = (a: number, b: number, c: number, d: number) => `${a}.${b}.${c}.${d}`;

export const DEFAULT_TRUSTTUNNEL_DNS = [ipv4(1, 1, 1, 1), ipv4(8, 8, 8, 8)] as const;
export const ADGUARD_NON_FILTERING_DNS = ipv4(46, 243, 231, 30);

export const TRUSTTUNNEL_TLS_PROFILES = [
  'chrome',
  'chrome_canary',
  'safari',
  'firefox',
  'okhttp',
  'openssl',
  'boringssl',
] as const;

export const TRUSTTUNNEL_TLS_AUTH_TYPES = [
  'none',
  'client_random',
  'client_random_auth_key',
] as const;

export const TRUSTTUNNEL_LISTEN_MODES = ['both', 'http2_only', 'quic_only'] as const;

export const TrustTunnelTlsProfileSchema = z.enum(TRUSTTUNNEL_TLS_PROFILES);
export type TrustTunnelTlsProfile = z.infer<typeof TrustTunnelTlsProfileSchema>;

export const TrustTunnelUpstreamProtocolSchema = z.enum(['http2', 'http3']);
export type TrustTunnelUpstreamProtocol = z.infer<typeof TrustTunnelUpstreamProtocolSchema>;

export const TrustTunnelTlsModeSchema = z.enum([
  'auto',
  'acme',
  'self-signed',
  'custom',
  'custom-pem',
]);
export type TrustTunnelTlsMode = z.infer<typeof TrustTunnelTlsModeSchema>;

export const TrustTunnelTlsAuthTypeSchema = z.enum(TRUSTTUNNEL_TLS_AUTH_TYPES);
export type TrustTunnelTlsAuthType = z.infer<typeof TrustTunnelTlsAuthTypeSchema>;

export const TrustTunnelListenModeSchema = z.enum(TRUSTTUNNEL_LISTEN_MODES);
export type TrustTunnelListenMode = z.infer<typeof TrustTunnelListenModeSchema>;

function randomHexBytes(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  if (
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.getRandomValues === 'function'
  ) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < byteLen; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function generateTrustTunnelAuthKey(): string {
  return randomHexBytes(16);
}

export function generateTrustTunnelPrefixMask(): string {
  return `${randomHexBytes(8)}/0f0f0f0f0f0f0f0f`;
}

export function resolveTrustTunnelTlsAuthType(
  rawType?: string,
  prefix?: string,
  authKey?: string,
): TrustTunnelTlsAuthType {
  if (rawType === 'none' || rawType === 'client_random' || rawType === 'client_random_auth_key') {
    return rawType;
  }
  if (authKey && authKey.trim() !== '') return 'client_random_auth_key';
  if (prefix && prefix.trim() !== '') return 'client_random';
  return 'none';
}

export const TrustTunnelClientSchema = z.object({
  id: z.string().optional(),
  email: z.string().min(1),
  username: z.string().optional(),
  password: z.string().optional(),
  enable: z.boolean().default(true),
  subId: z.string().default(''),
  totalGB: z.number().int().min(0).default(0),
  expiryTime: z.number().int().default(0),
  limitIp: z.number().int().min(0).default(0),
  tlsProfile: TrustTunnelTlsProfileSchema.optional(),
  upstreamProtocol: TrustTunnelUpstreamProtocolSchema.optional(),
  customSni: z.string().optional(),
  antiDpi: z.boolean().optional(),
  tlsAuthType: TrustTunnelTlsAuthTypeSchema.optional(),
  clientRandomPrefix: z.string().optional(),
  clientRandomAuthKey: z.string().optional(),
  comment: z.string().default(''),
  created_at: z.number().int().optional(),
  updated_at: z.number().int().optional(),
});
export type TrustTunnelClient = z.infer<typeof TrustTunnelClientSchema>;

const dnsArray = z.preprocess(
  (v) => {
    if (Array.isArray(v)) {
      return v
        .flatMap((entry) => String(entry).split(/[\r\n,]+/))
        .map((s) => s.trim())
        .filter(Boolean);
    }
    if (typeof v === 'string') {
      return v
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
    }
    return [...DEFAULT_TRUSTTUNNEL_DNS];
  },
  z.array(z.string()).default([...DEFAULT_TRUSTTUNNEL_DNS]),
);

export const TrustTunnelInboundSettingsSchema = z
  .object({
    hostname: z.string().optional(),
    customSni: z.string().optional(),
    upstreamProtocol: TrustTunnelUpstreamProtocolSchema.default('http2'),
    listenProtocolsMode: TrustTunnelListenModeSchema.default('both'),
    tlsProfile: TrustTunnelTlsProfileSchema.default('chrome'),
    antiDpi: z.boolean().default(false),
    tlsAuthType: TrustTunnelTlsAuthTypeSchema.optional(),
    clientRandomPrefix: z.string().optional(),
    clientRandomAuthKey: z.string().optional(),
    quicUdpPayloadSize: z.number().int().min(1200).max(1452).default(1350),
    quicEnableEarlyData: z.boolean().default(true),
    quicAllowActiveMigration: z.boolean().default(false),
    externalPort: z.number().int().min(0).max(65535).optional(),
    dns: dnsArray,
    hasIpv6: z.boolean().default(true),
    tlsMode: TrustTunnelTlsModeSchema.default('auto'),
    certPath: z.string().optional(),
    keyPath: z.string().optional(),
    serverCert: z.string().optional(),
    serverKey: z.string().optional(),
    clients: z.array(TrustTunnelClientSchema).default([]),
  })
  .loose();
export type TrustTunnelInboundSettings = z.infer<typeof TrustTunnelInboundSettingsSchema>;
