import { z } from 'zod';

export const OpenvpnClientSchema = z.object({
  id: z.string().optional(),
  email: z.string().min(1),
  enable: z.boolean().default(true),
  subId: z.string().default(''),
  totalGB: z.number().int().min(0).default(0),
  expiryTime: z.number().int().default(0),
  serial: z.string().optional(),
  cert: z.string().optional(),
  key: z.string().optional(),
  limitIp: z.number().int().min(0).default(0),
  comment: z.string().default(''),
  created_at: z.number().int().optional(),
  updated_at: z.number().int().optional(),
});
export type OpenvpnClient = z.infer<typeof OpenvpnClientSchema>;

const ipv4 = (a: number, b: number, c: number, d: number) => `${a}.${b}.${c}.${d}`;

export const DEFAULT_OVPN_SUBNET = `${ipv4(10, 8, 0, 0)}/24`;
export const DEFAULT_OVPN_DNS = [ipv4(1, 1, 1, 1), ipv4(8, 8, 8, 8)] as const;

const dnsArray = z.preprocess((v) => {
  if (Array.isArray(v)) return v;
  if (typeof v === 'string') {
    return v
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [...DEFAULT_OVPN_DNS];
}, z.array(z.string()).default([...DEFAULT_OVPN_DNS]));

export const OpenvpnInboundSettingsSchema = z
  .object({
    proto: z.enum(['udp', 'tcp-server', 'udp6', 'tcp6-server']).optional(),
    subnet: z.string().min(1).default(DEFAULT_OVPN_SUBNET),
    subnetIpv6: z.string().optional(),
    dns: dnsArray,
    dns6: z.array(z.string()).optional(),
    tlsMode: z.enum(['tls-crypt', 'tls-auth']).default('tls-crypt'),
    dataCiphers: z.string().min(1).default('AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305'),
    caCert: z.string().optional(),
    caKey: z.string().optional(),
    serverCert: z.string().optional(),
    serverKey: z.string().optional(),
    tlsKey: z.string().optional(),
    crlPem: z.string().optional(),
    revokedSerials: z.array(z.string()).optional(),
    clients: z.array(OpenvpnClientSchema).default([]),
  })
  .loose();
export type OpenvpnInboundSettings = z.infer<typeof OpenvpnInboundSettingsSchema>;
