import { z } from 'zod';

const ipv4 = (a: number, b: number, c: number, d: number) => `${a}.${b}.${c}.${d}`;

export const DEFAULT_TRUSTTUNNEL_DNS = [ipv4(1, 1, 1, 1), ipv4(8, 8, 8, 8)] as const;

export const TRUSTTUNNEL_TLS_PROFILES = [
  'chrome',
  'chrome_canary',
  'safari',
  'firefox',
  'okhttp',
  'openssl',
  'boringssl',
] as const;

export const TrustTunnelTlsProfileSchema = z.enum(TRUSTTUNNEL_TLS_PROFILES);
export type TrustTunnelTlsProfile = z.infer<typeof TrustTunnelTlsProfileSchema>;

export const TrustTunnelUpstreamProtocolSchema = z.enum(['http2', 'http3']);
export type TrustTunnelUpstreamProtocol = z.infer<typeof TrustTunnelUpstreamProtocolSchema>;

export const TrustTunnelTlsModeSchema = z.enum(['auto', 'acme', 'self-signed', 'custom']);
export type TrustTunnelTlsMode = z.infer<typeof TrustTunnelTlsModeSchema>;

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
  antiDpi: z.boolean().optional(),
  clientRandomPrefix: z.string().optional(),
  comment: z.string().default(''),
  created_at: z.number().int().optional(),
  updated_at: z.number().int().optional(),
});
export type TrustTunnelClient = z.infer<typeof TrustTunnelClientSchema>;

const dnsArray = z.preprocess(
  (v) => {
    if (Array.isArray(v)) return v;
    if (typeof v === 'string') {
      return v
        .split(',')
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
    tlsProfile: TrustTunnelTlsProfileSchema.default('chrome'),
    antiDpi: z.boolean().default(false),
    clientRandomPrefix: z.string().optional(),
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
