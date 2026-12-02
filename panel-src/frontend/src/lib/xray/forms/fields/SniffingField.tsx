import { useEffect, useRef, useState } from 'react';
import { Form } from 'antd';

import SniffingFields from '@/lib/xray/forms/SniffingFields';
import { SniffingSchema, type Sniffing } from '@/schemas/primitives/sniffing';

interface SniffingFieldProps {
  value?: Sniffing;
  onChange?: (next: Sniffing) => void;
  enableLabel: string;
}

export default function SniffingField({ value, onChange, enableLabel }: SniffingFieldProps) {
  const [form] = Form.useForm();
  const [initial] = useState(() => value ?? SniffingSchema.parse({}));
  const valueRef = useRef(value);
  useEffect(() => {
    valueRef.current = value;
  }, [value]);
  const onChangeRef = useRef(onChange);
  useEffect(() => {
    onChangeRef.current = onChange;
  });
  const lastSerialized = useRef(JSON.stringify(initial));

  useEffect(() => {
    if (value === undefined) return;
    const serialized = JSON.stringify(value);
    if (serialized === lastSerialized.current) return;
    lastSerialized.current = serialized;
    form.setFieldsValue({ sniffing: value });
  }, [value, form]);

  return (
    <Form
      form={form}
      component={false}
      colon={false}
      labelCol={{ sm: { span: 8 } }}
      wrapperCol={{ sm: { span: 14 } }}
      labelWrap
      initialValues={{ sniffing: initial }}
      onValuesChange={(_changed, allValues) => {
        const next = {
          ...(valueRef.current ?? SniffingSchema.parse({})),
          ...((allValues as { sniffing?: Partial<Sniffing> }).sniffing ?? {}),
        } as Sniffing;
        const serialized = JSON.stringify(next);
        if (serialized === lastSerialized.current) return;
        lastSerialized.current = serialized;
        onChangeRef.current?.(next);
      }}
    >
      <SniffingFields name={['sniffing']} form={form} enableLabel={enableLabel} />
    </Form>
  );
}
