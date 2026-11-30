import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Button, Collapse, Modal, Radio, Spin, Tag, Tooltip } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';

import { HttpUtil } from '@/utils';
import { activateOnKey } from '@/utils/a11y';
import type { Status } from '@/models/status';
import GeodataSection from './GeodataSection';
import './VersionModal.css';

interface BusyEvent {
  busy: boolean;
  tip?: string;
}

export interface XrayUpdateInfo {
  repo: string;
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  versions: string[];
}

interface VersionModalProps {
  open: boolean;
  status: Status;
  xrayUpdateInfo?: XrayUpdateInfo;
  onClose: () => void;
  onBusy: (e: BusyEvent) => void;
  onUpdated?: () => void;
}

const GEOFILES = [
  'geosite.dat',
  'geoip.dat',
  'geosite_IR.dat',
  'geoip_IR.dat',
  'geosite_RU.dat',
  'geoip_RU.dat',
];

function normalizeXrayTag(v?: string): string {
  return (v || '').trim().replace(/^[vV]/, '');
}

export default function VersionModal({
  open,
  status,
  xrayUpdateInfo,
  onClose,
  onBusy,
  onUpdated,
}: VersionModalProps) {
  const { t } = useTranslation();
  const [modal, modalContextHolder] = Modal.useModal();
  const [activeKey, setActiveKey] = useState<string | string[]>('1');
  const [versions, setVersions] = useState<string[]>(xrayUpdateInfo?.versions || []);
  const [fetchedInfo, setFetchedInfo] = useState<XrayUpdateInfo | null>(xrayUpdateInfo ?? null);
  const [loading, setLoading] = useState(false);

  const fetchVersions = useCallback(async () => {
    try {
      const infoMsg = await HttpUtil.get<XrayUpdateInfo>('/panel/api/server/getXrayUpdateInfo');
      if (infoMsg?.success && infoMsg.obj) {
        setFetchedInfo(infoMsg.obj);
        setVersions(infoMsg.obj.versions || []);
        return;
      }
      const msg = await HttpUtil.get<string[]>('/panel/api/server/getXrayVersion');
      if (msg?.success) setVersions(msg.obj || []);
    } finally {
      setLoading(false);
    }
  }, []);

  const [wasOpen, setWasOpen] = useState(false);
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) setLoading(true);
  }

  useEffect(() => {
    if (open) void fetchVersions();
  }, [open, fetchVersions]);

  function switchXrayVersion(version: string) {
    modal.confirm({
      title: t('pages.index.xraySwitchVersionDialog'),
      content: t('pages.index.xraySwitchVersionDialogDesc').replace('#version#', version),
      okText: t('confirm'),
      cancelText: t('cancel'),
      onOk: async () => {
        onClose();
        onBusy({ busy: true, tip: t('pages.index.dontRefresh') });
        try {
          await HttpUtil.post(`/panel/api/server/installXray/${version}`);
          onUpdated?.();
        } finally {
          onBusy({ busy: false });
        }
      },
    });
  }

  function updateGeofile(fileName: string) {
    const isSingle = !!fileName;
    modal.confirm({
      title: t('pages.index.geofileUpdateDialog'),
      content: isSingle
        ? t('pages.index.geofileUpdateDialogDesc').replace('#filename#', fileName)
        : t('pages.index.geofilesUpdateDialogDesc'),
      okText: t('confirm'),
      cancelText: t('cancel'),
      onOk: async () => {
        onClose();
        onBusy({ busy: true, tip: t('pages.index.dontRefresh') });
        const url = isSingle
          ? `/panel/api/server/updateGeofile/${fileName}`
          : '/panel/api/server/updateGeofile';
        try {
          await HttpUtil.post(url);
        } finally {
          onBusy({ busy: false });
        }
      },
    });
  }

  const activeKeyStr = Array.isArray(activeKey) ? activeKey[0] : activeKey;
  const effectiveInfo = fetchedInfo || xrayUpdateInfo || null;
  const currentNorm = normalizeXrayTag(effectiveInfo?.currentVersion || status?.xray?.version);

  return (
    <Modal open={open} title={t('pages.index.xrayUpdates')} footer={null} onCancel={onClose}>
      {modalContextHolder}
      <Spin spinning={loading}>
        <Collapse
          accordion
          activeKey={activeKey}
          onChange={setActiveKey}
          items={[
            {
              key: '1',
              label: 'Xray',
              children: (
                <>
                  <Alert
                    type="warning"
                    className="mb-12"
                    title={t('pages.index.xraySwitchClickDesk')}
                    showIcon
                  />
                  {effectiveInfo && (
                    <div className="version-fork-summary">
                      <div className="version-fork-meta">
                        <span>
                          {t('pages.index.xrayForkRepo')}: <Tag>{effectiveInfo.repo}</Tag>
                        </span>
                        <span>
                          {t('pages.index.xrayCurrentVersion')}:{' '}
                          <Tag color="blue">{effectiveInfo.currentVersion || `v${status?.xray?.version}`}</Tag>
                        </span>
                        {effectiveInfo.latestVersion && (
                          <span>
                            {t('pages.index.xrayLatestVersion')}:{' '}
                            <Tag color={effectiveInfo.updateAvailable ? 'orange' : 'green'}>
                              {effectiveInfo.latestVersion}
                            </Tag>
                          </span>
                        )}
                      </div>
                      {effectiveInfo.updateAvailable && effectiveInfo.latestVersion ? (
                        <Button
                          type="primary"
                          size="small"
                          onClick={() => switchXrayVersion(effectiveInfo.latestVersion)}
                        >
                          {t('pages.index.xrayUpdateNow')}
                        </Button>
                      ) : (
                        effectiveInfo.latestVersion && (
                          <Tag color="success">{t('pages.index.xrayUpToDate')}</Tag>
                        )
                      )}
                    </div>
                  )}
                  <div className="version-list">
                    {versions.map((version, index) => (
                      <div key={version} className="version-list-item">
                        <Tag color={index % 2 === 0 ? 'purple' : 'green'}>{version}</Tag>
                        <Radio
                          checked={!!currentNorm && normalizeXrayTag(version) === currentNorm}
                          onClick={() => switchXrayVersion(version)}
                        />
                      </div>
                    ))}
                  </div>
                </>
              ),
            },
            {
              key: '2',
              label: 'Geofiles',
              children: (
                <>
                  <div className="version-list">
                    {GEOFILES.map((file, index) => (
                      <div key={file} className="version-list-item">
                        <Tag color={index % 2 === 0 ? 'purple' : 'green'}>{file}</Tag>
                        <Tooltip title={t('update')}>
                          <ReloadOutlined
                            className="reload-icon"
                            role="button"
                            tabIndex={0}
                            aria-label={t('update')}
                            onClick={() => updateGeofile(file)}
                            onKeyDown={activateOnKey(() => updateGeofile(file))}
                          />
                        </Tooltip>
                      </div>
                    ))}
                  </div>
                  <div className="actions-row">
                    <Button onClick={() => updateGeofile('')}>
                      {t('pages.index.geofilesUpdateAll')}
                    </Button>
                  </div>
                </>
              ),
            },
            {
              key: '3',
              label: t('pages.index.geodataTitle'),
              children: (
                <GeodataSection active={activeKeyStr === '3'} onBusy={onBusy} onClose={onClose} />
              ),
            },
          ]}
        />
      </Spin>
    </Modal>
  );
}
