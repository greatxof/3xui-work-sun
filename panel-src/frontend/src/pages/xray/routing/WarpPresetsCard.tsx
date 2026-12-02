import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Button, Card, Space, Tag, Tooltip, message } from 'antd';
import { CheckCircleOutlined, DeleteOutlined, ThunderboltOutlined } from '@ant-design/icons';

import { HttpUtil } from '@/utils';

export interface WarpPresetStatusItem {
  id: string;
  name: string;
  description: string;
  defaultBase: boolean;
  domains: string[];
  active: boolean;
}

export interface WarpPresetsSnapshot {
  hasWarpMasque: boolean;
  presets: WarpPresetStatusItem[];
}

interface ApiMsg<T = unknown> {
  success?: boolean;
  msg?: string;
  obj?: T;
}

interface WarpPresetsCardProps {
  onApplied?: () => Promise<void> | void;
}

export default function WarpPresetsCard({ onApplied }: WarpPresetsCardProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [snapshot, setSnapshot] = useState<WarpPresetsSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void HttpUtil.get('/panel/api/xray/warp-presets')
      .then((raw) => {
        const res = raw as ApiMsg<WarpPresetsSnapshot>;
        if (active && res?.success && res.obj) {
          setSnapshot(res.obj);
        }
        if (active) {
          setLoading(false);
        }
      })
      .catch(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const runAction = async (endpoint: 'apply' | 'remove', preset: string) => {
    setBusyAction(`${endpoint}:${preset}`);
    try {
      const res = (await HttpUtil.post(`/panel/api/xray/warp-presets/${endpoint}`, {
        preset,
      })) as ApiMsg<WarpPresetsSnapshot>;
      if (!res?.success) {
        messageApi.error(res?.msg || t('somethingWentWrong'));
        return;
      }
      if (res.obj) {
        setSnapshot(res.obj);
      }
      messageApi.success(
        endpoint === 'apply'
          ? t('pages.xray.warpPresets.applied')
          : t('pages.xray.warpPresets.removed'),
      );
      await onApplied?.();
    } finally {
      setBusyAction(null);
    }
  };

  const hasAnyActive = Boolean(snapshot?.presets?.some((p) => p.active));
  const disabledNoOutbound = snapshot !== null && !snapshot.hasWarpMasque;

  return (
    <Card
      size="small"
      loading={loading && !snapshot}
      title={
        <Space size="small">
          <ThunderboltOutlined aria-hidden />
          <span>{t('pages.xray.warpPresets.title')}</span>
        </Space>
      }
      extra={
        <Space size="small" wrap>
          <Button
            size="small"
            type="primary"
            disabled={disabledNoOutbound || busyAction !== null}
            loading={busyAction === 'apply:all'}
            onClick={() => void runAction('apply', 'all')}
          >
            {t('pages.xray.warpPresets.applyAllBase')}
          </Button>
          <Button
            size="small"
            danger
            icon={<DeleteOutlined aria-hidden />}
            disabled={!hasAnyActive || busyAction !== null}
            loading={busyAction === 'remove:all'}
            onClick={() => void runAction('remove', 'all')}
          >
            {t('pages.xray.warpPresets.clearAll')}
          </Button>
        </Space>
      }
    >
      {messageContextHolder}
      {disabledNoOutbound && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 10 }}
          title={t('pages.xray.warpPresets.missingOutbound')}
        />
      )}
      <Space wrap size={[8, 8]}>
        {(snapshot?.presets ?? []).map((preset) => {
          const isBusy = busyAction === `apply:${preset.id}` || busyAction === `remove:${preset.id}`;
          const tooltipText =
            preset.id === 'google' ? t('pages.xray.warpPresets.googleTooltip') : preset.description;
          return (
            <Tooltip key={preset.id} title={`${tooltipText} (${preset.domains.length})`}>
              <Button
                size="small"
                type={preset.active ? 'primary' : 'default'}
                ghost={preset.active}
                icon={preset.active ? <CheckCircleOutlined aria-hidden /> : undefined}
                loading={isBusy}
                disabled={disabledNoOutbound && !preset.active}
                onClick={() => void runAction(preset.active ? 'remove' : 'apply', preset.id)}
              >
                <span>{preset.name}</span>
                {preset.active && (
                  <Tag color="green" style={{ marginInlineStart: 6, marginInlineEnd: 0 }}>
                    {t('pages.xray.warpPresets.activeTag')}
                  </Tag>
                )}
              </Button>
            </Tooltip>
          );
        })}
      </Space>
    </Card>
  );
}
