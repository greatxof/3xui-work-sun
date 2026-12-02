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
  const [busy, setBusy] = useState(false);

  const handleDownload = async () => {
    setBusy(true);
    try {
      await downloadPanelExport(
        buildMikroTikPanelExportUrl(inboundId, email),
        buildMikroTikFileName(email),
      );
    } catch {
      messageApi.error(t('somethingWentWrong'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {messageContextHolder}
      <Space wrap size={[8, 8]} style={{ marginTop: 6 }}>
        <Button
          size="small"
          icon={<DownloadOutlined aria-hidden />}
          loading={busy}
          disabled={busy}
          onClick={() => void handleDownload()}
        >
          {t('pages.clients.mikrotikExport')}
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

  const handleDownload = async () => {
    setBusyAction('download');
    try {
      await downloadPanelExport(
        buildOpenVPNPanelExportUrl(inboundId, email),
        buildOpenVPNFileName(email),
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
      const profile = await fetchPanelExportText(buildOpenVPNPanelExportUrl(inboundId, email));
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
          loading={busyAction === 'download'}
          disabled={busyAction !== null}
          onClick={() => void handleDownload()}
        >
          {t('subscription.openvpnDownload')}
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
