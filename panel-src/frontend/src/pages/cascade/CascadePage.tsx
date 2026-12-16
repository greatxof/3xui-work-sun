import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  ConfigProvider,
  Descriptions,
  Input,
  Layout,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  Upload,
  message,
} from 'antd';
import {
  CheckCircleOutlined,
  CloudDownloadOutlined,
  CloudUploadOutlined,
  CopyOutlined,
  DeleteOutlined,
  DeploymentUnitOutlined,
  ExclamationCircleOutlined,
  InboxOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SwapOutlined,
  SyncOutlined,
} from '@ant-design/icons';

import { httpRequest } from '@/api/http-init';
import { keys } from '@/api/queryKeys';
import { useTheme } from '@/hooks/useTheme';
import AppSidebar from '@/layouts/AppSidebar';
import { FileManager, HttpUtil } from '@/utils';
import type {
  CascadeDryRunResult,
  CascadeIPFamily,
  CascadeInboundItem,
  CascadeRoutingPreset,
  CascadeStatus,
  CascadeTrunkStatus,
  CascadeTrustTunnelItem,
} from './types';

const MAX_BUNDLE_BYTES = 256 * 1024;

const JSON_HEADERS = { 'Content-Type': 'application/json' };

function formatRoleColor(mode: string | undefined): string {
  if (mode === 'cascade') return 'green';
  if (mode === 'direct') return 'gold';
  return 'default';
}

function buildTomlExclusions(domains: string[], cidrs: string[]): string {
  const items = [...domains, ...cidrs].map((v) => `  ${JSON.stringify(v)},`);
  return `vpn_mode = "general"\nexclusions_tcp_early_ack_enabled = true\nexclusions = [\n${items.join('\n')}\n]`;
}

export default function CascadePage() {
  const { t } = useTranslation();
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const queryClient = useQueryClient();
  const [messageApi, messageContextHolder] = message.useMessage();

  const [status, setStatus] = useState<CascadeStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  // Exit bundle export modal
  const [exportModalOpen, setExportModalOpen] = useState(false);

  // Entry setup form state
  const [inputMode, setInputMode] = useState<'file' | 'paste'>('file');
  const [bundleText, setBundleText] = useState('');
  const [bundleFileMeta, setBundleFileMeta] = useState<{ name: string; size: number } | null>(null);
  const [ipFamily, setIpFamily] = useState<CascadeIPFamily>('ipv4');
  const [routingPreset, setRoutingPreset] = useState<CascadeRoutingPreset>('ru-direct');
  const [enableTrustTunnel, setEnableTrustTunnel] = useState(true);
  const [enableHysteria2, setEnableHysteria2] = useState(false);
  const [enableAmneziaWG, setEnableAmneziaWG] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<CascadeDryRunResult | null>(null);

  // Disable & Delete modals
  const [disableModalOpen, setDisableModalOpen] = useState(false);
  const [purgeState, setPurgeState] = useState(false);
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);

  const invalidatePanelQueries = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: keys.inbounds.root() });
    void queryClient.invalidateQueries({ queryKey: keys.inbounds.options() });
    void queryClient.invalidateQueries({ queryKey: keys.clients.root() });
    void queryClient.invalidateQueries({ queryKey: keys.xray.root() });
  }, [queryClient]);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const res = await HttpUtil.get<CascadeStatus>('/panel/api/cascade/status', undefined, {
        silent: true,
      });
      if (res.success && res.obj) {
        setStatus(res.obj);
        setErrorBanner(null);
      } else {
        setErrorBanner(res.msg || t('pages.cascade.errors.statusFailed'));
      }
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    let active = true;
    void HttpUtil.get<CascadeStatus>('/panel/api/cascade/status', undefined, {
      silent: true,
    })
      .then((res) => {
        if (!active) return;
        if (res.success && res.obj) {
          setStatus(res.obj);
          setErrorBanner(null);
        } else {
          setErrorBanner(res.msg || t('pages.cascade.errors.statusFailed'));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [t]);

  const clearBundleBuffer = useCallback(() => {
    setBundleText('');
    setBundleFileMeta(null);
  }, []);

  const handleExportExitBundle = async () => {
    setBusyAction('export');
    try {
      const resp = await httpRequest(
        'POST',
        '/panel/api/cascade/export-bundle',
        {},
        { headers: JSON_HEADERS },
      );
      const payload = resp.data;
      if (
        payload &&
        typeof payload === 'object' &&
        'success' in (payload as Record<string, unknown>) &&
        (payload as { success?: boolean }).success === false
      ) {
        const msg =
          (payload as { msg?: string }).msg || t('pages.cascade.errors.exportFailed');
        messageApi.error(msg);
        return;
      }
      const serialized =
        typeof payload === 'string'
          ? payload
          : `${JSON.stringify(payload, null, 2)}\n`;
      FileManager.downloadTextFile(serialized, 'exit-cascade-bundle.json', {
        type: 'application/json',
      });
      setExportModalOpen(false);
      messageApi.success(t('pages.cascade.deCard.success'));
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : t('pages.cascade.errors.exportFailed');
      messageApi.error(msg);
    } finally {
      setBusyAction(null);
    }
  };

  const handleDryRun = async () => {
    const trimmed = bundleText.trim();
    if (!trimmed) {
      messageApi.warning(t('pages.cascade.errors.emptyBundle'));
      return;
    }
    setBusyAction('dry-run');
    setErrorBanner(null);
    setDryRunResult(null);
    try {
      const res = await HttpUtil.post<CascadeDryRunResult>(
        '/panel/api/cascade/dry-run',
        {
          bundle: trimmed,
          ipFamily,
          ttPreset: routingPreset,
          routingPreset,
          enableTrustTunnel,
          enableHysteria2,
          enableAmneziaWG,
        },
        { headers: JSON_HEADERS, silent: true },
      );
      if (!res.success || !res.obj) {
        const msg = res.msg || t('pages.cascade.errors.dryRunFailed');
        setErrorBanner(msg);
        messageApi.error(msg);
        return;
      }
      setDryRunResult(res.obj);
      messageApi.success(
        t('pages.cascade.ruCard.dryRunOk', {
          domain: res.obj.exitDomain,
          ip: res.obj.resolvedExitAddress,
          trunks: String(res.obj.xrayTrunks.length),
        }),
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleApplyCascade = async () => {
    const trimmed = bundleText.trim();
    if (!trimmed) {
      messageApi.warning(t('pages.cascade.errors.emptyBundle'));
      return;
    }
    setBusyAction('apply');
    setErrorBanner(null);
    try {
      const res = await HttpUtil.post<CascadeStatus>(
        '/panel/api/cascade/set-exit',
        {
          bundle: trimmed,
          ipFamily,
          ttPreset: routingPreset,
          routingPreset,
          enableTrustTunnel,
          enableHysteria2,
          enableAmneziaWG,
        },
        { headers: JSON_HEADERS, silent: true },
      );
      // Clear secret bundle buffer immediately after submission regardless of outcome.
      clearBundleBuffer();
      setDryRunResult(null);
      if (!res.success || !res.obj) {
        const msg = res.msg || t('pages.cascade.errors.applyFailed');
        setErrorBanner(msg);
        messageApi.error(msg);
        invalidatePanelQueries();
        return;
      }
      setStatus(res.obj);
      invalidatePanelQueries();
      messageApi.success(t('pages.cascade.ruCard.applied'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleModeSwitch = async (nextMode: 'cascade' | 'direct') => {
    if (!status || status.mode === nextMode) return;
    setBusyAction('mode');
    setErrorBanner(null);
    try {
      const res = await HttpUtil.post<CascadeStatus>(
        '/panel/api/cascade/mode',
        { mode: nextMode },
        { headers: JSON_HEADERS, silent: true },
      );
      if (!res.success || !res.obj) {
        const msg = res.msg || t('pages.cascade.errors.modeFailed');
        setErrorBanner(msg);
        messageApi.error(msg);
        return;
      }
      setStatus(res.obj);
      invalidatePanelQueries();
      messageApi.success(t('pages.cascade.mode.switched'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleResync = async () => {
    setBusyAction('resync');
    setErrorBanner(null);
    try {
      const res = await HttpUtil.post<CascadeStatus>(
        '/panel/api/cascade/resync',
        {},
        { headers: JSON_HEADERS, silent: true },
      );
      if (!res.success || !res.obj) {
        const msg = res.msg || t('pages.cascade.errors.resyncFailed');
        setErrorBanner(msg);
        messageApi.error(msg);
        return;
      }
      setStatus(res.obj);
      invalidatePanelQueries();
      messageApi.success(t('pages.cascade.resync.success'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleDisable = async () => {
    setBusyAction('disable');
    setErrorBanner(null);
    try {
      const res = await HttpUtil.post<CascadeStatus>(
        '/panel/api/cascade/disable',
        { purgeState },
        { headers: JSON_HEADERS, silent: true },
      );
      if (!res.success || !res.obj) {
        const msg = res.msg || t('pages.cascade.errors.disableFailed');
        setErrorBanner(msg);
        messageApi.error(msg);
        return;
      }
      setStatus(res.obj);
      setDisableModalOpen(false);
      setPurgeState(false);
      invalidatePanelQueries();
      messageApi.success(t('pages.cascade.disable.success'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteCascade = async () => {
    setBusyAction('delete');
    setErrorBanner(null);
    try {
      const res = await HttpUtil.post<CascadeStatus>(
        '/panel/api/cascade/delete',
        {},
        { headers: JSON_HEADERS, silent: true },
      );
      if (!res.success || !res.obj) {
        const msg = res.msg || t('pages.cascade.errors.deleteFailed');
        setErrorBanner(msg);
        messageApi.error(msg);
        return;
      }
      setStatus(res.obj);
      setDeleteModalOpen(false);
      clearBundleBuffer();
      setDryRunResult(null);
      invalidatePanelQueries();
      messageApi.success(t('pages.cascade.delete.success'));
    } finally {
      setBusyAction(null);
    }
  };

  const copyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      messageApi.success(t('pages.cascade.bypassCard.copied'));
    } catch {
      messageApi.error(t('somethingWentWrong'));
    }
  };

  const roleLabel = useMemo(() => {
    if (!status) return t('pages.cascade.roles.standalone');
    if (status.mode === 'cascade') return t('pages.cascade.roles.cascade');
    if (status.mode === 'direct') return t('pages.cascade.roles.direct');
    return t('pages.cascade.roles.standalone');
  }, [status, t]);

  const showResyncButton = Boolean(
    status?.canResync ||
      status?.nginxStreamSynced === false ||
      status?.nginxHttpSynced === false ||
      errorBanner,
  );

  const cascadeInboundColumns = useMemo(
    () => [
      { title: t('pages.cascade.inbounds.tag'), dataIndex: 'tag', key: 'tag' },
      { title: t('pages.cascade.inbounds.remark'), dataIndex: 'remark', key: 'remark' },
      {
        title: t('pages.cascade.inbounds.protocol'),
        dataIndex: 'protocol',
        key: 'protocol',
        render: (val: string) => <Tag>{val.toUpperCase()}</Tag>,
      },
      { title: t('pages.cascade.inbounds.port'), dataIndex: 'port', key: 'port' },
      {
        title: t('pages.cascade.inbounds.status'),
        dataIndex: 'enable',
        key: 'enable',
        render: (enabled: boolean) =>
          enabled ? (
            <Tag color="green">{t('pages.cascade.health.active')}</Tag>
          ) : (
            <Tag>{t('pages.cascade.health.inactive')}</Tag>
          ),
      },
    ],
    [t],
  );

  const trunkColumns = useMemo(
    () => [
      {
        title: t('pages.cascade.trunks.trunkId'),
        dataIndex: 'id',
        key: 'id',
        render: (val: string, row: CascadeTrunkStatus) => (
          <Space size="small">
            <Typography.Text strong>{val}</Typography.Text>
            {row.outboundTag && <Tag>{row.outboundTag}</Tag>}
          </Space>
        ),
      },
      {
        title: t('pages.cascade.trunks.kind'),
        dataIndex: 'kind',
        key: 'kind',
      },
      {
        title: t('pages.cascade.trunks.sni'),
        dataIndex: 'serverName',
        key: 'serverName',
        render: (val: string, row: CascadeTrunkStatus) => `${val}:${row.port}`,
      },
      {
        title: t('pages.cascade.trunks.health'),
        key: 'health',
        render: (_: unknown, row: CascadeTrunkStatus) => {
          if (row.alive === true) {
            return (
              <Tag color="green" icon={<CheckCircleOutlined aria-hidden />}>
                {t('pages.cascade.health.online')}
                {typeof row.delayMs === 'number' && row.delayMs > 0 ? ` (${row.delayMs} ms)` : ''}
              </Tag>
            );
          }
          if (row.alive === false) {
            return (
              <Tag color="red" icon={<ExclamationCircleOutlined aria-hidden />}>
                {t('pages.cascade.health.offline')}
              </Tag>
            );
          }
          return <Tag>{t('pages.cascade.health.probing')}</Tag>;
        },
      },
    ],
    [t],
  );

  const ttColumns = useMemo(
    () => [
      { title: t('pages.cascade.bypassCard.ttTable.tag'), dataIndex: 'tag', key: 'tag' },
      {
        title: t('pages.cascade.bypassCard.ttTable.port'),
        key: 'port',
        render: (_: unknown, row: CascadeTrustTunnelItem) =>
          row.isMux443 ? `443 (mux → ${row.listenPort})` : String(row.listenPort),
      },
      {
        title: t('pages.cascade.bypassCard.ttTable.sni'),
        dataIndex: 'customSni',
        key: 'customSni',
        render: (val: string | null) => val || '—',
      },
      {
        title: t('pages.cascade.bypassCard.ttTable.protocol'),
        dataIndex: 'upstreamProtocol',
        key: 'upstreamProtocol',
      },
      {
        title: t('pages.cascade.bypassCard.ttTable.tls'),
        dataIndex: 'tlsProfile',
        key: 'tlsProfile',
      },
    ],
    [t],
  );

  const ruDomains = status?.ruDirectDomains ?? [];
  const ruCidrs = status?.ruDirectCidrs ?? [];
  const cascadeInbounds = status?.cascadeInbounds ?? [];

  return (
    <ConfigProvider theme={antdThemeConfig}>
      {messageContextHolder}
      <Layout className={`cascade-page${isDark ? ' is-dark' : ''}${isUltra ? ' is-ultra' : ''}`}>
        <AppSidebar />
        <Layout className="content-shell">
          <Layout.Content id="content-layout" className="content-area">
            <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
              <Card
                loading={loading && !status}
                title={
                  <Space size="small">
                    <DeploymentUnitOutlined aria-hidden />
                    <span>{t('pages.cascade.statusCard')}</span>
                    <Tag color={formatRoleColor(status?.mode)}>{roleLabel}</Tag>
                  </Space>
                }
                extra={
                  <Space wrap size="small">
                    {status?.enabled && (
                      <>
                        <Segmented
                          value={status.mode === 'direct' ? 'direct' : 'cascade'}
                          disabled={busyAction !== null}
                          options={[
                            { label: t('pages.cascade.mode.cascade'), value: 'cascade' },
                            { label: t('pages.cascade.mode.direct'), value: 'direct' },
                          ]}
                          onChange={(val) => void handleModeSwitch(val as 'cascade' | 'direct')}
                        />
                        <Button
                          disabled={busyAction !== null}
                          onClick={() => setDisableModalOpen(true)}
                        >
                          {t('pages.cascade.disable.button')}
                        </Button>
                      </>
                    )}
                    {showResyncButton && (
                      <Button
                        icon={<SyncOutlined aria-hidden />}
                        loading={busyAction === 'resync'}
                        disabled={busyAction !== null}
                        onClick={() => void handleResync()}
                      >
                        {t('pages.cascade.resync.button')}
                      </Button>
                    )}
                    <Button
                      danger
                      icon={<DeleteOutlined aria-hidden />}
                      loading={busyAction === 'delete'}
                      disabled={busyAction !== null}
                      onClick={() => setDeleteModalOpen(true)}
                    >
                      {t('pages.cascade.delete.button')}
                    </Button>
                    <Button
                      icon={<ReloadOutlined aria-hidden />}
                      loading={loading}
                      disabled={busyAction !== null}
                      onClick={() => void loadStatus()}
                    >
                      {t('pages.cascade.refresh')}
                    </Button>
                  </Space>
                }
              >
                <Typography.Paragraph type="secondary" style={{ marginTop: 0 }}>
                  {t('pages.cascade.subtitle')}
                </Typography.Paragraph>

                {errorBanner && (
                  <Alert
                    type="error"
                    showIcon
                    closable
                    onClose={() => setErrorBanner(null)}
                    title={errorBanner}
                    style={{ marginBottom: 16 }}
                  />
                )}

                <Descriptions bordered size="small" column={{ xs: 1, sm: 2, lg: 3 }}>
                  <Descriptions.Item label={t('pages.cascade.fields.role')}>
                    <Tag color={formatRoleColor(status?.mode)}>{roleLabel}</Tag>
                  </Descriptions.Item>
                  <Descriptions.Item label={t('pages.cascade.fields.exitNode')}>
                    {status?.exitDomain ? (
                      <span>
                        {status.exitDomain} ({status.resolvedExitAddress || '—'})
                      </span>
                    ) : (
                      '—'
                    )}
                  </Descriptions.Item>
                  <Descriptions.Item label={t('pages.cascade.fields.ipFamily')}>
                    {status?.ipFamily ? status.ipFamily.toUpperCase() : '—'}
                  </Descriptions.Item>
                  <Descriptions.Item label={t('pages.cascade.fields.nginxStream')}>
                    {status?.nginxStreamSynced === true ? (
                      <Tag color="green">{t('pages.cascade.health.synced')}</Tag>
                    ) : status?.nginxStreamSynced === false ? (
                      <Tag color="red">{t('pages.cascade.health.drift')}</Tag>
                    ) : (
                      <Tag>{t('pages.cascade.health.unknown')}</Tag>
                    )}
                  </Descriptions.Item>
                  <Descriptions.Item label={t('pages.cascade.fields.nginxHttp')}>
                    {status?.nginxHttpSynced === true ? (
                      <Tag color="green">{t('pages.cascade.health.synced')}</Tag>
                    ) : status?.nginxHttpSynced === false ? (
                      <Tag color="red">{t('pages.cascade.health.drift')}</Tag>
                    ) : (
                      <Tag>{t('pages.cascade.health.unknown')}</Tag>
                    )}
                  </Descriptions.Item>
                  <Descriptions.Item label={t('pages.cascade.fields.ttProfiles')}>
                    <Space size="small">
                      <Typography.Text strong>{cascadeInbounds.length}</Typography.Text>
                      {(status?.routingPreset || status?.ttPreset) && (
                        <Tag>{status?.routingPreset || status?.ttPreset}</Tag>
                      )}
                    </Space>
                  </Descriptions.Item>
                </Descriptions>

                {cascadeInbounds.length > 0 && (
                  <div style={{ marginTop: 16 }}>
                    <Typography.Text strong style={{ display: 'block', marginBottom: 8 }}>
                      {t('pages.cascade.inbounds.title')}
                    </Typography.Text>
                    <Table<CascadeInboundItem>
                      size="small"
                      pagination={false}
                      rowKey={(row) => `${row.id}-${row.tag}`}
                      dataSource={cascadeInbounds}
                      columns={cascadeInboundColumns}
                    />
                  </div>
                )}

                {status?.enabled && (status.xrayTrunks?.length ?? 0) > 0 && (
                  <div style={{ marginTop: 16 }}>
                    <Typography.Text strong style={{ display: 'block', marginBottom: 8 }}>
                      {t('pages.cascade.trunks.title')}
                    </Typography.Text>
                    <Table<CascadeTrunkStatus>
                      size="small"
                      pagination={false}
                      rowKey={(row) => row.id}
                      dataSource={status.xrayTrunks}
                      columns={trunkColumns}
                    />
                  </div>
                )}
              </Card>

              <Row gutter={[16, 16]}>
                <Col xs={24} lg={10}>
                  <Card
                    style={{ height: '100%' }}
                    title={
                      <Space size="small">
                        <CloudDownloadOutlined aria-hidden />
                        <span>{t('pages.cascade.deCard.title')}</span>
                      </Space>
                    }
                  >
                    <Typography.Paragraph type="secondary">
                      {t('pages.cascade.deCard.desc')}
                    </Typography.Paragraph>

                    {status?.enabled && (
                      <Alert
                        type="warning"
                        showIcon
                        style={{ marginBottom: 16 }}
                        title={t('pages.cascade.deCard.blockedOnActiveRu')}
                      />
                    )}

                    <Button
                      type="primary"
                      icon={<CloudDownloadOutlined aria-hidden />}
                      disabled={Boolean(status?.enabled) || busyAction !== null}
                      loading={busyAction === 'export'}
                      onClick={() => setExportModalOpen(true)}
                    >
                      {t('pages.cascade.deCard.button')}
                    </Button>
                  </Card>
                </Col>

                <Col xs={24} lg={14}>
                  <Card
                    style={{ height: '100%' }}
                    title={
                      <Space size="small">
                        <CloudUploadOutlined aria-hidden />
                        <span>{t('pages.cascade.ruCard.title')}</span>
                      </Space>
                    }
                  >
                    <Typography.Paragraph type="secondary">
                      {t('pages.cascade.ruCard.desc')}
                    </Typography.Paragraph>

                    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                      <Segmented
                        value={inputMode}
                        disabled={busyAction !== null}
                        options={[
                          { label: t('pages.cascade.ruCard.inputFile'), value: 'file' },
                          { label: t('pages.cascade.ruCard.inputPaste'), value: 'paste' },
                        ]}
                        onChange={(v) => setInputMode(v as 'file' | 'paste')}
                      />

                      {inputMode === 'file' ? (
                        <Upload.Dragger
                          accept=".json,application/json"
                          maxCount={1}
                          showUploadList={false}
                          disabled={busyAction !== null}
                          beforeUpload={(file) => {
                            if (file.size > MAX_BUNDLE_BYTES) {
                              messageApi.error(t('pages.cascade.errors.fileTooLarge'));
                              return Upload.LIST_IGNORE;
                            }
                            void file.text().then((txt) => {
                              setBundleText(txt);
                              setBundleFileMeta({ name: file.name, size: file.size });
                              setDryRunResult(null);
                            });
                            return false;
                          }}
                        >
                          <p className="ant-upload-drag-icon">
                            <InboxOutlined aria-hidden />
                          </p>
                          <p className="ant-upload-text">{t('pages.cascade.ruCard.dragText')}</p>
                          {bundleFileMeta && (
                            <Tag color="blue">
                              {t('pages.cascade.ruCard.fileLoaded', {
                                name: bundleFileMeta.name,
                                size: String(bundleFileMeta.size),
                              })}
                            </Tag>
                          )}
                        </Upload.Dragger>
                      ) : (
                        <Input.TextArea
                          rows={5}
                          aria-label={t('pages.cascade.ruCard.inputPaste')}
                          value={bundleText}
                          disabled={busyAction !== null}
                          placeholder={t('pages.cascade.ruCard.pastePlaceholder')}
                          onChange={(e) => {
                            setBundleText(e.target.value);
                            setDryRunResult(null);
                          }}
                        />
                      )}

                      <Row gutter={12}>
                        <Col xs={24} sm={12}>
                          <Typography.Text
                            type="secondary"
                            style={{ display: 'block', marginBottom: 4 }}
                          >
                            {t('pages.cascade.ruCard.ipFamilyLabel')}
                          </Typography.Text>
                          <Select<CascadeIPFamily>
                            aria-label={t('pages.cascade.ruCard.ipFamilyLabel')}
                            style={{ width: '100%' }}
                            value={ipFamily}
                            disabled={busyAction !== null}
                            onChange={setIpFamily}
                            options={[
                              { value: 'ipv4', label: 'IPv4' },
                              { value: 'ipv6', label: 'IPv6' },
                              { value: 'auto', label: 'Auto (IPv4 / IPv6)' },
                            ]}
                          />
                        </Col>
                        <Col xs={24} sm={12}>
                          <Typography.Text
                            type="secondary"
                            style={{ display: 'block', marginBottom: 4 }}
                          >
                            {t('pages.cascade.ruCard.ttPresetLabel')}
                          </Typography.Text>
                          <Select<CascadeRoutingPreset>
                            aria-label={t('pages.cascade.ruCard.ttPresetLabel')}
                            style={{ width: '100%' }}
                            value={routingPreset}
                            disabled={busyAction !== null}
                            onChange={setRoutingPreset}
                            options={[
                              { value: 'ru-direct', label: t('pages.cascade.ruCard.presetRuDirect') },
                              { value: 'full', label: t('pages.cascade.ruCard.presetFull') },
                            ]}
                          />
                        </Col>
                      </Row>

                      <div>
                        <Typography.Text
                          type="secondary"
                          style={{ display: 'block', marginBottom: 6 }}
                        >
                          {t('pages.cascade.ruCard.protocolsLabel')}
                        </Typography.Text>
                        <Space wrap>
                          <Checkbox
                            checked={enableTrustTunnel}
                            disabled={busyAction !== null}
                            onChange={(e) => setEnableTrustTunnel(e.target.checked)}
                          >
                            {t('pages.cascade.ruCard.enableTrustTunnel')}
                          </Checkbox>
                          <Checkbox
                            checked={enableHysteria2}
                            disabled={busyAction !== null}
                            onChange={(e) => setEnableHysteria2(e.target.checked)}
                          >
                            {t('pages.cascade.ruCard.enableHysteria2')}
                          </Checkbox>
                          <Checkbox
                            checked={enableAmneziaWG}
                            disabled={busyAction !== null}
                            onChange={(e) => setEnableAmneziaWG(e.target.checked)}
                          >
                            {t('pages.cascade.ruCard.enableAmneziaWG')}
                          </Checkbox>
                        </Space>
                      </div>

                      {dryRunResult && (
                        <Alert
                          type="success"
                          showIcon
                          title={t('pages.cascade.ruCard.dryRunOk', {
                            domain: dryRunResult.exitDomain,
                            ip: dryRunResult.resolvedExitAddress,
                            trunks: String(dryRunResult.xrayTrunks.length),
                          })}
                        />
                      )}

                      <Space wrap>
                        <Button
                          icon={<SafetyCertificateOutlined aria-hidden />}
                          loading={busyAction === 'dry-run'}
                          disabled={!bundleText.trim() || busyAction !== null}
                          onClick={() => void handleDryRun()}
                        >
                          {t('pages.cascade.ruCard.dryRunButton')}
                        </Button>
                        <Button
                          type="primary"
                          icon={<SwapOutlined aria-hidden />}
                          loading={busyAction === 'apply'}
                          disabled={!bundleText.trim() || busyAction !== null}
                          onClick={() => void handleApplyCascade()}
                        >
                          {t('pages.cascade.ruCard.applyButton')}
                        </Button>
                      </Space>
                    </Space>
                  </Card>
                </Col>
              </Row>

              <Card
                title={t('pages.cascade.bypassCard.title')}
                extra={
                  <Space wrap size="small">
                    <Button
                      size="small"
                      icon={<CopyOutlined aria-hidden />}
                      disabled={ruDomains.length === 0}
                      onClick={() => void copyText(ruDomains.join('\n'))}
                    >
                      {t('pages.cascade.bypassCard.copyLines')}
                    </Button>
                    <Button
                      size="small"
                      icon={<CopyOutlined aria-hidden />}
                      disabled={ruDomains.length === 0}
                      onClick={() => void copyText(buildTomlExclusions(ruDomains, ruCidrs))}
                    >
                      {t('pages.cascade.bypassCard.copyToml')}
                    </Button>
                  </Space>
                }
              >
                <Alert
                  type="info"
                  showIcon
                  style={{ marginBottom: 16 }}
                  title={t('pages.cascade.bypassCard.subNotice')}
                />

                {status && (status.trustTunnelSuite?.length ?? 0) > 0 && (
                  <Table<CascadeTrustTunnelItem>
                    size="small"
                    pagination={false}
                    style={{ marginBottom: 16 }}
                    rowKey={(row) => `${row.tag}-${row.listenPort}`}
                    dataSource={status.trustTunnelSuite}
                    columns={ttColumns}
                  />
                )}

                <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                  <Typography.Text strong>
                    {t('pages.cascade.bypassCard.domainsTitle')}
                  </Typography.Text>
                  <Space wrap size={[6, 6]}>
                    {ruDomains.map((dom) => (
                      <Tag key={dom}>{dom}</Tag>
                    ))}
                  </Space>
                  {ruCidrs.length > 0 && (
                    <>
                      <Typography.Text strong style={{ marginTop: 8 }}>
                        {t('pages.cascade.bypassCard.cidrsTitle')}
                      </Typography.Text>
                      <Space wrap size={[6, 6]}>
                        {ruCidrs.map((cidr) => (
                          <Tag key={cidr}>{cidr}</Tag>
                        ))}
                      </Space>
                    </>
                  )}
                </Space>
              </Card>

              <Modal
                open={exportModalOpen}
                title={t('pages.cascade.deCard.modalTitle')}
                okText={t('pages.cascade.deCard.confirm')}
                cancelText={t('cancel')}
                confirmLoading={busyAction === 'export'}
                onOk={() => void handleExportExitBundle()}
                onCancel={() => setExportModalOpen(false)}
              >
                <Alert
                  type="warning"
                  showIcon
                  title={t('pages.cascade.deCard.modalWarning')}
                />
              </Modal>

              <Modal
                open={disableModalOpen}
                title={t('pages.cascade.disable.modalTitle')}
                okText={t('pages.cascade.disable.confirm')}
                okButtonProps={{ danger: true }}
                cancelText={t('cancel')}
                confirmLoading={busyAction === 'disable'}
                onOk={() => void handleDisable()}
                onCancel={() => setDisableModalOpen(false)}
              >
                <Typography.Paragraph>{t('pages.cascade.disable.modalDesc')}</Typography.Paragraph>
                <Checkbox checked={purgeState} onChange={(e) => setPurgeState(e.target.checked)}>
                  {t('pages.cascade.disable.purgeState')}
                </Checkbox>
              </Modal>

              <Modal
                open={deleteModalOpen}
                title={t('pages.cascade.delete.modalTitle')}
                okText={t('pages.cascade.delete.confirm')}
                okButtonProps={{ danger: true }}
                cancelText={t('cancel')}
                confirmLoading={busyAction === 'delete'}
                onOk={() => void handleDeleteCascade()}
                onCancel={() => setDeleteModalOpen(false)}
              >
                <Typography.Paragraph>{t('pages.cascade.delete.modalDesc')}</Typography.Paragraph>
              </Modal>
            </Space>
          </Layout.Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
}
