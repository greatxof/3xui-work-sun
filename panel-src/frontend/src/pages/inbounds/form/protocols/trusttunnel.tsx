import { useId } from 'react';
import { Form, Input, Select, Switch } from 'antd';
import { Controller, useFormContext } from 'react-hook-form';

import { FormField } from '@/components/form/rhf';
import {
  DEFAULT_TRUSTTUNNEL_DNS,
  TRUSTTUNNEL_TLS_PROFILES,
} from '@/schemas/protocols/inbound/trusttunnel';

const UPSTREAM_PROTOCOL_OPTIONS = [
  { value: 'http2', label: 'HTTP/2 (TCP/TLS)' },
  { value: 'http3', label: 'HTTP/3 (QUIC/UDP)' },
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
];

export default function TrustTunnelFields() {
  const uid = useId();
  const { control, watch } = useFormContext();
  const defaultDnsText = DEFAULT_TRUSTTUNNEL_DNS.join(', ');
  const tlsMode = watch('settings.tlsMode') as string | undefined;

  return (
    <>
      <FormField name={['settings', 'hostname']} label="Hostname (TLS SNI)">
        <Input placeholder="vpn.example.com" />
      </FormField>

      <FormField name={['settings', 'upstreamProtocol']} label="Upstream Protocol">
        <Select options={UPSTREAM_PROTOCOL_OPTIONS} />
      </FormField>

      <FormField name={['settings', 'tlsProfile']} label="TLS Fingerprint Profile">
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

      <FormField name={['settings', 'antiDpi']} label="Anti-DPI" valueProp="checked">
        <Switch />
      </FormField>

      <FormField name={['settings', 'hasIpv6']} label="IPv6 Routing" valueProp="checked">
        <Switch />
      </FormField>

      <FormField name={['settings', 'customSni']} label="Custom SNI (optional)">
        <Input placeholder="cdn.example.com" />
      </FormField>

      <FormField name={['settings', 'clientRandomPrefix']} label="Client Random Prefix (optional)">
        <Input placeholder="a0b0/f0f0" />
      </FormField>

      <Form.Item htmlFor={`${uid}-tt-dns`} label="DNS Upstreams">
        <Controller
          control={control}
          name="settings.dns"
          render={({ field }) => {
            const textValue = Array.isArray(field.value)
              ? field.value.join(', ')
              : typeof field.value === 'string'
                ? field.value
                : defaultDnsText;
            return (
              <Input
                id={`${uid}-tt-dns`}
                value={textValue}
                placeholder={defaultDnsText}
                onChange={(e) => {
                  const parts = e.target.value
                    .split(',')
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
