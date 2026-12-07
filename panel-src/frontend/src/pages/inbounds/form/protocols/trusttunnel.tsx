import { useId } from 'react';
import { Button, Divider, Form, Input, InputNumber, Select, Space, Switch } from 'antd';
import { Controller, useFormContext } from 'react-hook-form';

import { FormField } from '@/components/form/rhf';
import {
  ADGUARD_NON_FILTERING_DNS,
  DEFAULT_TRUSTTUNNEL_DNS,
  TRUSTTUNNEL_TLS_PROFILES,
  generateTrustTunnelAuthKey,
  generateTrustTunnelPrefixMask,
  resolveTrustTunnelTlsAuthType,
} from '@/schemas/protocols/inbound/trusttunnel';

const UPSTREAM_PROTOCOL_OPTIONS = [
  { value: 'http2', label: 'HTTP/2 (TCP/TLS)' },
  { value: 'http3', label: 'HTTP/3 (QUIC/UDP)' },
];

const LISTEN_MODE_OPTIONS = [
  { value: 'both', label: 'TCP + UDP (HTTP/2 & QUIC)' },
  { value: 'http2_only', label: 'TCP HTTP/2 Only' },
  { value: 'quic_only', label: 'UDP QUIC Only' },
];

const TLS_PROFILE_OPTIONS = TRUSTTUNNEL_TLS_PROFILES.map((p) => ({
  value: p,
  label: p,
}));

const TLS_MODE_OPTIONS = [
  { value: 'auto', label: 'Auto (ACME or Self-Signed)' },
  { value: 'acme', label: "Let's Encrypt (ACME)" },
  { value: 'self-signed', label: 'Self-Signed (ECDSA P-256)' },
  { value: 'custom', label: 'Custom Cert/Key Paths' },
  { value: 'custom-pem', label: 'Custom Inline PEM' },
];

const TLS_AUTH_TYPE_OPTIONS = [
  { value: 'none', label: 'None' },
  { value: 'client_random', label: 'Client Random (Hex Prefix/Mask)' },
  { value: 'client_random_auth_key', label: 'Client Random Auth Key (HKDF+AES)' },
];

export default function TrustTunnelFields() {
  const uid = useId();
  const { control, setValue, watch } = useFormContext();
  const defaultDnsText = DEFAULT_TRUSTTUNNEL_DNS.join('\n');
  const tlsMode = watch('settings.tlsMode') as string | undefined;
  const listenMode = (watch('settings.listenProtocolsMode') as string | undefined) || 'both';
  const rawAuthType = watch('settings.tlsAuthType') as string | undefined;
  const currentPrefix = watch('settings.clientRandomPrefix') as string | undefined;
  const currentAuthKey = watch('settings.clientRandomAuthKey') as string | undefined;
  const effectiveAuthType = resolveTrustTunnelTlsAuthType(
    rawAuthType,
    currentPrefix,
    currentAuthKey,
  );

  return (
    <>
      <FormField name={['settings', 'hostname']} label="Hostname (TLS SNI)">
        <Input placeholder="vpn.example.com" />
      </FormField>

      <FormField name={['settings', 'upstreamProtocol']} label="Upstream Protocol">
        <Select options={UPSTREAM_PROTOCOL_OPTIONS} />
      </FormField>

      <FormField name={['settings', 'listenProtocolsMode']} label="Server Listener Mode">
        <Select options={LISTEN_MODE_OPTIONS} />
      </FormField>

      <FormField name={['settings', 'tlsProfile']} label="TLS Fingerprint">
        <Select options={TLS_PROFILE_OPTIONS} />
      </FormField>

      <FormField name={['settings', 'tlsMode']} label="TLS Certificate Mode">
        <Select options={TLS_MODE_OPTIONS} />
      </FormField>

      {tlsMode === 'custom' && (
        <>
          <FormField name={['settings', 'certPath']} label="Certificate Chain Path">
            <Input placeholder="/var/lib/3xui-preview-acme/fullchain.pem" />
          </FormField>
          <FormField name={['settings', 'keyPath']} label="Private Key Path">
            <Input placeholder="/var/lib/3xui-preview-acme/privkey.pem" />
          </FormField>
        </>
      )}

      {tlsMode === 'custom-pem' && (
        <>
          <FormField name={['settings', 'serverCert']} label="Certificate PEM">
            <Input.TextArea
              rows={4}
              placeholder="-----BEGIN CERTIFICATE-----"
              style={{ fontFamily: 'monospace' }}
            />
          </FormField>
          <FormField name={['settings', 'serverKey']} label="Private Key PEM">
            <Input.TextArea
              rows={4}
              placeholder="Paste PEM-encoded private key"
              style={{ fontFamily: 'monospace' }}
            />
          </FormField>
        </>
      )}

      <Divider plain>Advanced</Divider>

      <FormField name={['settings', 'customSni']} label="Custom SNI (optional)">
        <Input placeholder="cdn.example.com" />
      </FormField>

      <FormField
        name={['settings', 'externalPort']}
        label="External Client Port (optional)"
        extra="Leave empty or 0 to use inbound listen port; set 443 when muxed behind Nginx stream."
      >
        <InputNumber
          min={0}
          max={65535}
          style={{ width: '100%' }}
          placeholder="0 (use listen port)"
        />
      </FormField>

      <Form.Item htmlFor={`${uid}-tt-auth-type`} label="TLS Authentication Type">
        <Select
          id={`${uid}-tt-auth-type`}
          value={effectiveAuthType}
          options={TLS_AUTH_TYPE_OPTIONS}
          onChange={(val) => {
            setValue('settings.tlsAuthType', val, { shouldDirty: true });
          }}
        />
      </Form.Item>

      {effectiveAuthType === 'client_random' && (
        <Form.Item
          htmlFor={`${uid}-tt-cr-prefix`}
          label="Client Random (Hex Prefix/Mask)"
          extra="Comma-separated hex prefixes or prefix/mask pairs (e.g. abcdef, 0a0b0c/0f0f0f)."
        >
          <Controller
            control={control}
            name="settings.clientRandomPrefix"
            render={({ field }) => (
              <Space.Compact style={{ display: 'flex' }}>
                <Input
                  id={`${uid}-tt-cr-prefix`}
                  value={field.value || ''}
                  placeholder="a1b2c3d4/0f0f0f0f"
                  onChange={(e) => field.onChange(e.target.value)}
                />
                <Button
                  type="default"
                  onClick={() =>
                    setValue('settings.clientRandomPrefix', generateTrustTunnelPrefixMask(), {
                      shouldDirty: true,
                    })
                  }
                >
                  Generate
                </Button>
              </Space.Compact>
            )}
          />
        </Form.Item>
      )}

      {effectiveAuthType === 'client_random_auth_key' && (
        <Form.Item
          htmlFor={`${uid}-tt-cr-key`}
          label="Client Random Auth Key (HKDF+AES)"
          extra="32-char hex key (16 bytes) for HKDF-SHA256 + AES-128 client_random authentication."
        >
          <Controller
            control={control}
            name="settings.clientRandomAuthKey"
            render={({ field }) => (
              <Space.Compact style={{ display: 'flex' }}>
                <Input
                  id={`${uid}-tt-cr-key`}
                  value={field.value || ''}
                  placeholder="00112233445566778899aabbccddeeff"
                  onChange={(e) => field.onChange(e.target.value)}
                />
                <Button
                  type="default"
                  onClick={() =>
                    setValue('settings.clientRandomAuthKey', generateTrustTunnelAuthKey(), {
                      shouldDirty: true,
                    })
                  }
                >
                  Generate
                </Button>
              </Space.Compact>
            )}
          />
        </Form.Item>
      )}

      <FormField name={['settings', 'antiDpi']} label="Anti-DPI" valueProp="checked">
        <Switch />
      </FormField>

      <FormField
        name={['settings', 'hasIpv6']}
        label="Allow IPv6 connections via the server"
        valueProp="checked"
      >
        <Switch />
      </FormField>

      {listenMode !== 'http2_only' && (
        <>
          <FormField
            name={['settings', 'quicUdpPayloadSize']}
            label="QUIC UDP Payload Size (PMTU)"
            extra="1200..1452 bytes (default 1350; 1250 recommended for mobile networks)."
          >
            <InputNumber min={1200} max={1452} style={{ width: '100%' }} />
          </FormField>

          <FormField
            name={['settings', 'quicEnableEarlyData']}
            label="QUIC Early Data (0-RTT)"
            valueProp="checked"
          >
            <Switch />
          </FormField>

          <FormField
            name={['settings', 'quicAllowActiveMigration']}
            label="QUIC Active Migration (Wi-Fi ↔ LTE)"
            valueProp="checked"
          >
            <Switch />
          </FormField>
        </>
      )}

      <Form.Item
        htmlFor={`${uid}-tt-dns`}
        label="DNS Upstreams"
        extra={`One address per line or comma-separated (fallback: ${ADGUARD_NON_FILTERING_DNS} AdGuard Non-filtering DNS).`}
      >
        <Controller
          control={control}
          name="settings.dns"
          render={({ field }) => {
            const textValue = Array.isArray(field.value)
              ? field.value.join('\n')
              : typeof field.value === 'string'
                ? field.value
                : defaultDnsText;
            return (
              <Input.TextArea
                id={`${uid}-tt-dns`}
                rows={3}
                value={textValue}
                placeholder={defaultDnsText}
                onChange={(e) => {
                  const parts = e.target.value
                    .split(/[\r\n,]+/)
                    .map((s) => s.trim())
                    .filter(Boolean);
                  field.onChange(parts.length > 0 ? parts : [...DEFAULT_TRUSTTUNNEL_DNS]);
                }}
              />
            );
          }}
        />
      </Form.Item>
    </>
  );
}
