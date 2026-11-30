import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Form, Input, Select } from 'antd';
import { Controller, useFormContext } from 'react-hook-form';

import { FormField } from '@/components/form/rhf';
import { DEFAULT_OVPN_DNS, DEFAULT_OVPN_SUBNET } from '@/schemas/protocols/inbound/openvpn';

const TLS_MODE_OPTIONS = [
  { value: 'tls-crypt', label: 'tls-crypt' },
  { value: 'tls-auth', label: 'tls-auth' },
];

export default function OpenvpnFields() {
  const { t } = useTranslation();
  const uid = useId();
  const { control } = useFormContext();
  const defaultDnsText = DEFAULT_OVPN_DNS.join(', ');

  return (
    <>
      <FormField name={['settings', 'subnet']} label={t('pages.inbounds.form.ovpnSubnet')}>
        <Input placeholder={DEFAULT_OVPN_SUBNET} />
      </FormField>

      <Form.Item htmlFor={`${uid}-ovpn-dns`} label={t('pages.inbounds.form.ovpnDns')}>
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
                id={`${uid}-ovpn-dns`}
                value={textValue}
                placeholder={defaultDnsText}
                onChange={(e) => {
                  const parts = e.target.value
                    .split(',')
                    .map((s) => s.trim())
                    .filter(Boolean);
                  field.onChange(parts.length > 0 ? parts : [...DEFAULT_OVPN_DNS]);
                }}
              />
            );
          }}
        />
      </Form.Item>

      <FormField name={['settings', 'tlsMode']} label={t('pages.inbounds.form.ovpnTlsMode')}>
        <Select options={TLS_MODE_OPTIONS} />
      </FormField>

      <FormField
        name={['settings', 'dataCiphers']}
        label={t('pages.inbounds.form.ovpnDataCiphers')}
      >
        <Input placeholder="AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305" />
      </FormField>
    </>
  );
}
