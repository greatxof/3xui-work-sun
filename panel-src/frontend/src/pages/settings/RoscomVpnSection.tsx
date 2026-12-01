import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, Card, Select, Space, Switch, Tag, Typography, message } from 'antd';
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
    lastError?: string;
    sourceRepo?: string;
    files?: Record<string, { name: string; sha256: string; size: number; updatedAt: number }>;
  };
  cachedGeo: boolean;
  cachedMihomo: boolean;
  mirrorBaseUrl: string;
  happDeeplink: string;
  incyDeeplink: string;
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
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = (await HttpUtil.get('/panel/api/setting/roscomvpn/status')) as ApiMsg<RoscomVpnStatusPayload>;
      if (res?.success && res.obj) {
        setStatus(res.obj);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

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
