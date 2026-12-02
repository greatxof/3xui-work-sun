import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, Space, message } from 'antd';
import { CopyOutlined, DownloadOutlined } from '@ant-design/icons';

import { ClipboardManager } from '@/utils';
import {
  buildMikroTikFileName,
  buildMikroTikPanelExportUrl,
  buildOpenVPNFileName,
  buildOpenVPNPanelExportUrl,
  downloadPanelExport,
  fetchPanelExportText,
  type MikroTikExportMode,
  type OpenVPNExportMode,
} from '@/pages/clients/tunnelExport';

export function MikroTikExportButtons({
  inboundId,
  email,
}: {
  inboundId: number;
  email: string;
}) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [busyMode, setBusyMode] = useState<MikroTikExportMode | null>(null);

  const handleDownload = async (mode: MikroTikExportMode) => {
    setBusyMode(mode);
    try {
      await downloadPanelExport(
        buildMikroTikPanelExportUrl(inboundId, email, mode),
        buildMikroTikFileName(email, mode),
      );
    } catch {
      messageApi.error(t('somethingWentWrong'));
    } finally {
      setBusyMode(null);
    }
  };

  return (
    <>
      {messageContextHolder}
      <Space wrap size={[8, 8]} style={{ marginTop: 6 }}>
        <Button
          size="small"
          icon={<DownloadOutlined aria-hidden />}
          loading={busyMode === 'split'}
          disabled={busyMode !== null}
          onClick={() => void handleDownload('split')}
        >
          {t('pages.clients.mikrotikSplit')}
        </Button>
        <Button
          size="small"
          icon={<DownloadOutlined aria-hidden />}
          loading={busyMode === 'full'}
          disabled={busyMode !== null}
          onClick={() => void handleDownload('full')}
        >
          {t('pages.clients.mikrotikFull')}
        </Button>
      </Space>
    </>
  );
}

export function OpenVPNExportButtons({
  inboundId,
  email,
  showCopy = false,
}: {
  inboundId: number;
  email: string;
  showCopy?: boolean;
}) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const handleDownload = async (mode: OpenVPNExportMode) => {
    setBusyAction(mode);
    try {
      await downloadPanelExport(
        buildOpenVPNPanelExportUrl(inboundId, email, mode),
        buildOpenVPNFileName(email, mode),
      );
    } catch {
      messageApi.error(t('somethingWentWrong'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleCopy = async () => {
    setBusyAction('copy');
    try {
      const profile = await fetchPanelExportText(buildOpenVPNPanelExportUrl(inboundId, email, 'full'));
      const ok = await ClipboardManager.copyText(profile);
      if (ok) messageApi.success(t('copied'));
    } catch {
      messageApi.error(t('somethingWentWrong'));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <>
      {messageContextHolder}
      <Space wrap size={[8, 8]}>
        <Button
          size="small"
          type="primary"
          icon={<DownloadOutlined aria-hidden />}
          loading={busyAction === 'full'}
          disabled={busyAction !== null}
          onClick={() => void handleDownload('full')}
        >
          {t('subscription.openvpnDownload')}
        </Button>
        <Button
          size="small"
          icon={<DownloadOutlined aria-hidden />}
          loading={busyAction === 'split'}
          disabled={busyAction !== null}
          onClick={() => void handleDownload('split')}
        >
          {t('subscription.openvpnDownloadSplit')}
        </Button>
        {showCopy && (
          <Button
            size="small"
            icon={<CopyOutlined aria-hidden />}
            loading={busyAction === 'copy'}
            disabled={busyAction !== null}
            onClick={() => void handleCopy()}
          >
            {t('copy')}
          </Button>
        )}
      </Space>
    </>
  );
}
