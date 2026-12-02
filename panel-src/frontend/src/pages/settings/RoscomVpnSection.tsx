import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Button, Card, Select, Space, Switch, Tag, Typography, message } from 'antd';
import { CloudDownloadOutlined, CopyOutlined, SyncOutlined } from '@ant-design/icons';

import { ClipboardManager, HttpUtil } from '@/utils';
import { SettingListItem } from '@/components/ui';

export interface RoscomVpnConfigState {
  enabled: boolean;
  autoSync: boolean;
  syncIntervalHours: number;
  useLocalMirror: boolean;
  clashSmartMode: boolean;
  happProfile: 'default' | 'whitelist' | 'jsonsub' | 'off';
  incyProfile: 'default' | 'whitelist' | 'jsonsub' | 'off';
}

export interface RoscomVpnStatusPayload {
  config: RoscomVpnConfigState;
  meta: {
    status: string;
    lastSyncAt: number;
    lastSyncedAt?: string;
    nextSyncAt?: string;
    syncIntervalHours?: number;
    lastError?: string;
    sourceRepo?: string;
    files?: Record<string, { name: string; sha256: string; size: number; updatedAt: number }>;
  };
  lastSyncedAt?: string;
  nextSyncAt?: string;
  syncIntervalHours?: number;
  lastError?: string;
  cachedGeo: boolean;
  cachedMihomo: boolean;
  mirrorBaseUrl: string;
  happDeeplink: string;
  incyDeeplink: string;
}

function formatLastSynced(iso?: string, unixSec?: number): string {
  const date = iso ? new Date(iso) : unixSec && unixSec > 0 ? new Date(unixSec * 1000) : null;
  if (!date || Number.isNaN(date.getTime())) {
    return '';
  }
  return date.toLocaleString();
}

interface ApiMsg<T = unknown> {
  success?: boolean;
  msg?: string;
  obj?: T;
}

interface RoscomVpnSectionProps {
  mode: 'clash' | 'happ' | 'incy';
}

export default function RoscomVpnSection({ mode }: RoscomVpnSectionProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [status, setStatus] = useState<RoscomVpnStatusPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let active = true;
    void HttpUtil.get('/panel/api/setting/roscomvpn/status').then((raw) => {
      const res = raw as ApiMsg<RoscomVpnStatusPayload>;
      if (active) {
        if (res?.success && res.obj) {
          setStatus(res.obj);
        }
        setLoading(false);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const saveConfig = async (patch: Partial<RoscomVpnConfigState>) => {
    if (!status) return;
    const next: RoscomVpnConfigState = { ...status.config, ...patch };
    setSaving(true);
    try {
      const res = (await HttpUtil.post(
        '/panel/api/setting/roscomvpn/config',
        next,
      )) as ApiMsg<RoscomVpnStatusPayload>;
      if (res?.success && res.obj) {
        setStatus(res.obj);
        messageApi.success(t('pages.settings.roscomvpn.saved'));
      } else {
        messageApi.error(res?.msg || t('somethingWentWrong'));
      }
    } finally {
      setSaving(false);
    }
  };

  const syncNow = async () => {
    setSyncing(true);
    try {
      const res = (await HttpUtil.post('/panel/api/setting/roscomvpn/sync')) as ApiMsg<RoscomVpnStatusPayload>;
      if (res?.obj) {
        setStatus(res.obj);
      }
      if (res?.success) {
        messageApi.success(t('pages.settings.roscomvpn.syncSuccess'));
      } else {
        messageApi.error(res?.msg || t('somethingWentWrong'));
      }
    } finally {
      setSyncing(false);
    }
  };

  const cfg = status?.config;
  const metaStatus = status?.meta?.status || 'never_synced';
  const fileCount = Object.keys(status?.meta?.files || {}).length;
  const statusColor = metaStatus === 'ok' ? 'green' : metaStatus === 'degraded' ? 'orange' : 'default';
  const formattedLastSync = formatLastSynced(
    status?.lastSyncedAt || status?.meta?.lastSyncedAt,
    status?.meta?.lastSyncAt,
  );
  const intervalHours =
    status?.syncIntervalHours || status?.meta?.syncIntervalHours || cfg?.syncIntervalHours || 6;
  const lastError = status?.lastError || status?.meta?.lastError || '';

  const deeplink = mode === 'happ' ? status?.happDeeplink : mode === 'incy' ? status?.incyDeeplink : '';

  return (
    <Card
      size="small"
      loading={loading && !status}
      style={{ marginBottom: 12 }}
      title={
        <Space size="small" wrap>
          <CloudDownloadOutlined aria-hidden />
          <span>{t('pages.settings.roscomvpn.title')}</span>
          <Tag color={statusColor}>
            {metaStatus} ({fileCount})
          </Tag>
          <Typography.Text type="secondary" style={{ fontSize: 12, fontWeight: 400 }}>
            {formattedLastSync
              ? t('pages.settings.roscomvpn.lastSynced', { time: formattedLastSync })
              : t('pages.settings.roscomvpn.neverSynced')}
          </Typography.Text>
          {cfg?.autoSync !== false && (
            <Tag color="blue">{t('pages.settings.roscomvpn.autoSyncBadge', { hours: intervalHours })}</Tag>
          )}
        </Space>
      }
      extra={
        <Button
          size="small"
          type="primary"
          icon={<SyncOutlined spin={syncing} aria-hidden />}
          loading={syncing}
          onClick={() => void syncNow()}
        >
          {t('pages.settings.roscomvpn.syncNow')}
        </Button>
      }
    >
      {messageContextHolder}
      {lastError && (
        <Alert
          type="warning"
          showIcon
          banner
          style={{ marginBottom: 8 }}
          title={t('pages.settings.roscomvpn.syncWarningKeepingCache', { error: lastError })}
        />
      )}
      <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
        {t('pages.settings.roscomvpn.desc')}
      </Typography.Text>

      <SettingListItem
        paddings="small"
        title={t('pages.settings.roscomvpn.enabled')}
        description={t('pages.settings.roscomvpn.enabledDesc')}
      >
        <Switch
          checked={Boolean(cfg?.enabled)}
          loading={saving}
          onChange={(v) => void saveConfig({ enabled: v })}
        />
      </SettingListItem>

      <SettingListItem
        paddings="small"
        title={t('pages.settings.roscomvpn.useLocalMirror')}
        description={t('pages.settings.roscomvpn.useLocalMirrorDesc')}
      >
        <Switch
          checked={Boolean(cfg?.useLocalMirror)}
          loading={saving}
          onChange={(v) => void saveConfig({ useLocalMirror: v })}
        />
      </SettingListItem>

      {mode === 'clash' && (
        <SettingListItem
          paddings="small"
          title={t('pages.settings.roscomvpn.clashSmartMode')}
          description={t('pages.settings.roscomvpn.clashSmartModeDesc')}
        >
          <Switch
            checked={Boolean(cfg?.clashSmartMode)}
            loading={saving}
            onChange={(v) => void saveConfig({ clashSmartMode: v })}
          />
        </SettingListItem>
      )}

      {mode === 'happ' && (
        <SettingListItem
          paddings="small"
          title={t('pages.settings.roscomvpn.profileSelect')}
          description={t('pages.settings.roscomvpn.profileSelectDesc')}
        >
          <Space wrap>
            <Select
              aria-label={t('pages.settings.roscomvpn.profileSelect')}
              value={cfg?.happProfile || 'default'}
              style={{ minWidth: 160 }}
              disabled={saving}
              onChange={(v) => void saveConfig({ happProfile: v })}
              options={[
                { value: 'default', label: 'DEFAULT (RU/BY Direct)' },
                { value: 'whitelist', label: 'WHITELIST' },
                { value: 'jsonsub', label: 'JSONSUB' },
                { value: 'off', label: 'Off' },
              ]}
            />
            {deeplink && (
              <Button
                size="small"
                icon={<CopyOutlined aria-hidden />}
                onClick={() => {
                  void ClipboardManager.copyText(deeplink);
                  messageApi.success(t('copied'));
                }}
              >
                {t('pages.settings.roscomvpn.copyDeeplink')}
              </Button>
            )}
          </Space>
        </SettingListItem>
      )}

      {mode === 'incy' && (
        <SettingListItem
          paddings="small"
          title={t('pages.settings.roscomvpn.profileSelect')}
          description={t('pages.settings.roscomvpn.profileSelectDesc')}
        >
          <Space wrap>
            <Select
              aria-label={t('pages.settings.roscomvpn.profileSelect')}
              value={cfg?.incyProfile || 'default'}
              style={{ minWidth: 160 }}
              disabled={saving}
              onChange={(v) => void saveConfig({ incyProfile: v })}
              options={[
                { value: 'default', label: 'DEFAULT (RU/BY Direct)' },
                { value: 'whitelist', label: 'WHITELIST' },
                { value: 'jsonsub', label: 'JSONSUB' },
                { value: 'off', label: 'Off' },
              ]}
            />
            {deeplink && (
              <Button
                size="small"
                icon={<CopyOutlined aria-hidden />}
                onClick={() => {
                  void ClipboardManager.copyText(deeplink);
                  messageApi.success(t('copied'));
                }}
              >
                {t('pages.settings.roscomvpn.copyDeeplink')}
              </Button>
            )}
          </Space>
        </SettingListItem>
      )}
    </Card>
  );
}
