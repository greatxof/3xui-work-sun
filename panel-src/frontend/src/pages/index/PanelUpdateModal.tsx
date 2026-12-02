import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Button, Modal, Tag, Typography, message } from 'antd';
import { CheckOutlined, CopyOutlined } from '@ant-design/icons';

import { ClipboardManager } from '@/utils';
import { formatPanelVersion } from '@/lib/panel-version';
import './PanelUpdateModal.css';

export interface PanelUpdateInfo {
  channel?: string;
  currentVersion: string;
  latestVersion: string;
  currentCommit?: string;
  latestCommit?: string;
  updateAvailable: boolean;
}

interface BusyEvent {
  busy: boolean;
  tip?: string;
}

interface PanelUpdateModalProps {
  open: boolean;
  info: PanelUpdateInfo;
  devChannelEnable?: boolean;
  onChannelChange?: (dev: boolean) => void | Promise<void>;
  onClose: () => void;
  onBusy?: (e: BusyEvent) => void;
}

const QUICK_INSTALL_URL =
  'https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh';

export function buildCliUpgradeCommand(latestVersion?: string): string {
  const raw = (latestVersion || '').trim();
  const base = `curl -fsSL ${QUICK_INSTALL_URL} | sudo bash -s -- --upgrade`;
  if (!raw) return base;
  const tag = raw.startsWith('v') ? raw : `v${raw}`;
  return `${base} --version ${tag}`;
}

export default function PanelUpdateModal({ open, info, onClose }: PanelUpdateModalProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [copied, setCopied] = useState(false);

  const upgradeCommand = buildCliUpgradeCommand(info.latestVersion);
  const currentLabel = formatPanelVersion(info.currentVersion || window.X_UI_CUR_VER) || '?';
  const latestLabel = formatPanelVersion(info.latestVersion) || '-';

  async function handleCopyCommand() {
    const ok = await ClipboardManager.copyText(upgradeCommand);
    if (ok) {
      setCopied(true);
      messageApi.success(t('copied'));
      window.setTimeout(() => setCopied(false), 2000);
    }
  }

  return (
    <>
      {messageContextHolder}
      <Modal
        open={open}
        title={t('pages.index.updatePanel')}
        footer={null}
        width={560}
        onCancel={onClose}
      >
        <Alert
          type="info"
          className="mb-12"
          title={t('pages.index.panelCliUpgradeDesc')}
          showIcon
        />

        <div className="version-list mb-12">
          <div className="version-list-item">
            <span>{t('pages.index.currentPanelVersion')}</span>
            <Tag color="green">{currentLabel}</Tag>
          </div>
          {info.updateAvailable ? (
            <div className="version-list-item">
              <span>{t('pages.index.latestPanelVersion')}</span>
              <Tag color="purple">{latestLabel}</Tag>
            </div>
          ) : (
            <div className="version-list-item">
              <span>{t('pages.index.panelUpToDate')}</span>
              <Tag color="green">{t('pages.index.panelUpToDate')}</Tag>
            </div>
          )}
        </div>

        <Typography.Text type="secondary" className="upgrade-cmd-label">
          {t('pages.index.upgradeCommandLabel')}
        </Typography.Text>
        <pre className="upgrade-cmd-box">
          <code>{upgradeCommand}</code>
        </pre>

        <div className="actions-row">
          <Button onClick={onClose}>{t('close')}</Button>
          <Button
            type="primary"
            icon={copied ? <CheckOutlined aria-hidden /> : <CopyOutlined aria-hidden />}
            onClick={() => void handleCopyCommand()}
          >
            {t('pages.index.copyUpgradeCommand')}
          </Button>
        </div>
      </Modal>
    </>
  );
}
