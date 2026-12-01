import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Button,
  Card,
  Empty,
  Input,
  InputNumber,
  Popconfirm,
  Space,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  ApiOutlined,
  DeleteOutlined,
  GlobalOutlined,
  PlusOutlined,
  ReloadOutlined,
} from '@ant-design/icons';

import { HttpUtil } from '@/utils';
import { onNumber } from '@/utils/onNumber';

export interface SubscriptionSourceItem {
  id: string;
  name: string;
  url: string;
  countryCode: string;
  enabled: boolean;
  timeoutSec: number;
  cacheTtlSec: number;
  priority: number;
  lastSuccessAt: number;
  lastError?: string;
  lastNodeCount: number;
  createdAt: number;
}

interface ApiMsg<T = unknown> {
  success?: boolean;
  msg?: string;
  obj?: T;
}

export default function SubscriptionAggregatorTab() {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [sources, setSources] = useState<SubscriptionSourceItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);

  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [countryCode, setCountryCode] = useState('');
  const [timeoutSec, setTimeoutSec] = useState<number>(5);
  const [cacheTtlSec, setCacheTtlSec] = useState<number>(300);
  const [priority, setPriority] = useState<number>(10);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = (await HttpUtil.get('/panel/api/setting/sub-sources')) as ApiMsg<{
        sources?: SubscriptionSourceItem[];
      }>;
      if (res?.success && res.obj) {
        setSources(res.obj.sources ?? []);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    void HttpUtil.get('/panel/api/setting/sub-sources').then((raw) => {
      const res = raw as ApiMsg<{ sources?: SubscriptionSourceItem[] }>;
      if (active && res?.success && res.obj) {
        setSources(res.obj.sources ?? []);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const handleAdd = async () => {
    if (!url.trim()) {
      return;
    }
    setAdding(true);
    try {
      const res = (await HttpUtil.post('/panel/api/setting/sub-sources', {
        name: name.trim(),
        url: url.trim(),
        countryCode: countryCode.trim().toUpperCase(),
        enabled: true,
        timeoutSec,
        cacheTtlSec,
        priority,
      })) as ApiMsg<{ sources?: SubscriptionSourceItem[] }>;
      if (res?.success) {
        setSources(res.obj?.sources ?? []);
        setName('');
        setUrl('');
        setCountryCode('');
        messageApi.success(t('pages.settings.subAggregatorAddSuccess'));
      } else {
        messageApi.error(res?.msg ?? t('somethingWentWrong'));
      }
    } finally {
      setAdding(false);
    }
  };

  const handleToggle = async (src: SubscriptionSourceItem, enabled: boolean) => {
    setBusyId(src.id);
    try {
      const res = (await HttpUtil.post(`/panel/api/setting/sub-sources/${encodeURIComponent(src.id)}`, {
        ...src,
        enabled,
      })) as ApiMsg<{ source?: SubscriptionSourceItem }>;
      if (res?.success) {
        messageApi.success(t('pages.settings.subAggregatorSaveSuccess'));
        await load();
      } else {
        messageApi.error(res?.msg ?? t('somethingWentWrong'));
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleTest = async (src: SubscriptionSourceItem) => {
    setBusyId(src.id);
    try {
      const res = (await HttpUtil.post(`/panel/api/setting/sub-sources/${encodeURIComponent(src.id)}/test`, {})) as ApiMsg<{
        ok: boolean;
        nodeCount: number;
        format: string;
        error?: string;
      }>;
      if (res?.success && res.obj?.ok) {
        messageApi.success(
          t('pages.settings.subAggregatorTestSuccess', {
            count: res.obj.nodeCount,
            format: res.obj.format || 'uri',
          }),
        );
      } else {
        messageApi.error(res?.obj?.error ?? res?.msg ?? t('somethingWentWrong'));
      }
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (id: string) => {
    setBusyId(id);
    try {
      const res = (await HttpUtil.post(`/panel/api/setting/sub-sources/${encodeURIComponent(id)}/del`, {})) as ApiMsg<{
        sources?: SubscriptionSourceItem[];
      }>;
      if (res?.success) {
        setSources(res.obj?.sources ?? []);
        messageApi.success(t('pages.settings.subAggregatorDeleteSuccess'));
      } else {
        messageApi.error(res?.msg ?? t('somethingWentWrong'));
      }
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Space orientation="vertical" size={14} style={{ width: '100%' }}>
      {messageContextHolder}
      <Card
        size="small"
        title={
          <Space size={8}>
            <GlobalOutlined aria-hidden />
            <span>{t('pages.settings.subAggregatorCardTitle')}</span>
          </Space>
        }
        extra={
          <Button
            size="small"
            icon={<ReloadOutlined aria-hidden />}
            loading={loading}
            onClick={() => void load()}
          >
            {t('pages.settings.subAggregatorRefreshBtn')}
          </Button>
        }
      >
        <Typography.Paragraph type="secondary" style={{ marginBottom: 12 }}>
          {t('pages.settings.subAggregatorSubtitle')}
        </Typography.Paragraph>

        <Card size="small" type="inner" title={t('pages.settings.subAggregatorAddTitle')} style={{ marginBottom: 14 }}>
          <Space orientation="vertical" size={8} style={{ width: '100%' }}>
            <Space wrap style={{ width: '100%' }}>
              <Input
                aria-label={t('pages.settings.subAggregatorNameLabel')}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t('pages.settings.subAggregatorNamePlaceholder')}
                addonBefore={t('pages.settings.subAggregatorNameLabel')}
                style={{ width: 230 }}
              />
              <Input
                aria-label={t('pages.settings.subAggregatorCountryLabel')}
                value={countryCode}
                onChange={(e) => setCountryCode(e.target.value)}
                maxLength={2}
                placeholder={t('pages.settings.subAggregatorCountryPlaceholder')}
                addonBefore={t('pages.settings.subAggregatorCountryLabel')}
                style={{ width: 210 }}
              />
              <InputNumber
                aria-label={t('pages.settings.subAggregatorTimeoutLabel')}
                min={2}
                max={15}
                value={timeoutSec}
                onChange={onNumber((v) => setTimeoutSec(v))}
                addonBefore={t('pages.settings.subAggregatorTimeoutLabel')}
              />
              <InputNumber
                aria-label={t('pages.settings.subAggregatorCacheTtlLabel')}
                min={30}
                max={86400}
                value={cacheTtlSec}
                onChange={onNumber((v) => setCacheTtlSec(v))}
                addonBefore={t('pages.settings.subAggregatorCacheTtlLabel')}
              />
              <InputNumber
                aria-label={t('pages.settings.subAggregatorPriorityLabel')}
                min={0}
                max={1000}
                value={priority}
                onChange={onNumber((v) => setPriority(v))}
                addonBefore={t('pages.settings.subAggregatorPriorityLabel')}
              />
            </Space>
            <Space.Compact style={{ width: '100%' }}>
              <Input
                aria-label={t('pages.settings.subAggregatorUrlLabel')}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder={t('pages.settings.subAggregatorUrlPlaceholder')}
                addonBefore={t('pages.settings.subAggregatorUrlLabel')}
              />
              <Button
                type="primary"
                icon={<PlusOutlined aria-hidden />}
                loading={adding}
                disabled={!url.trim()}
                onClick={() => void handleAdd()}
              >
                {t('pages.settings.subAggregatorAddBtn')}
              </Button>
            </Space.Compact>
          </Space>
        </Card>

        {sources.length === 0 ? (
          <Empty description={t('pages.settings.subAggregatorEmpty')} />
        ) : (
          <Space orientation="vertical" size={8} style={{ width: '100%' }}>
            {sources.map((src) => (
              <Card key={src.id} size="small">
                <Space wrap style={{ width: '100%', justifyContent: 'space-between' }}>
                  <Space wrap size={8}>
                    <strong>{src.name}</strong>
                    {src.countryCode && <Tag>{src.countryCode}</Tag>}
                    <Typography.Text code ellipsis style={{ maxWidth: 320 }}>
                      {src.url}
                    </Typography.Text>
                    {src.lastError ? (
                      <Tag color="red">
                        {t('pages.settings.subAggregatorStatusErr', { error: src.lastError })}
                      </Tag>
                    ) : src.lastNodeCount > 0 ? (
                      <Tag color="green">
                        {t('pages.settings.subAggregatorStatusOk', { count: src.lastNodeCount })}
                      </Tag>
                    ) : null}
                  </Space>
                  <Space size={8}>
                    <Switch
                      aria-label={t('pages.settings.subAggregatorNameLabel') + ': ' + src.name}
                      size="small"
                      checked={src.enabled}
                      loading={busyId === src.id}
                      onChange={(val) => void handleToggle(src, val)}
                    />
                    <Button
                      size="small"
                      icon={<ApiOutlined aria-hidden />}
                      loading={busyId === src.id}
                      onClick={() => void handleTest(src)}
                    >
                      {t('pages.settings.subAggregatorTestBtn')}
                    </Button>
                    <Popconfirm
                      title={t('confirm')}
                      onConfirm={() => void handleDelete(src.id)}
                    >
                      <Button
                        size="small"
                        danger
                        icon={<DeleteOutlined aria-hidden />}
                        loading={busyId === src.id}
                      />
                    </Popconfirm>
                  </Space>
                </Space>
              </Card>
            ))}
          </Space>
        )}
      </Card>
    </Space>
  );
}
