import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Button,
  Collapse,
  Divider,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  ApiOutlined,
  PlayCircleOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  SearchOutlined,
  SyncOutlined,
} from '@ant-design/icons';
import { FormProvider, useForm } from 'react-hook-form';
import type { FieldErrors } from 'react-hook-form';

import { HttpUtil } from '@/utils';
import { FormField } from '@/components/form/rhf';
import {
  extractFirstFormError,
  isValidIPv4,
  isValidIPv6,
  isValidLoopbackHost,
  reportActionFailure,
  reportThrownError,
} from './sidecarFormUtils';

interface UsqueModalProps {
  open: boolean;
  onClose: () => void;
  onSynced?: () => void;
}

interface UsqueSettingsView {
  enabled: boolean;
  mode: 'socks' | 'l4-socks';
  bindHost: string;
  port: number;
  username: string;
  hasPassword: boolean;
  sni: string;
  connectPort: number;
  endpointV4: string;
  endpointV6: string;
  useIPv6: boolean;
  useHTTP2: boolean;
  alwaysReconnect: boolean;
  noTunnelIPv4: boolean;
  noTunnelIPv6: boolean;
  outboundTag: string;
}

interface UsqueDeviceView {
  registered: boolean;
  deviceId?: string;
  ipv4?: string;
  ipv6?: string;
  endpointV4?: string;
  endpointV6?: string;
  endpointH2V4?: string;
  endpointH2V6?: string;
}

interface SidecarProcessStatus {
  name: string;
  running: boolean;
  binaryPath: string;
  binaryFound: boolean;
  pid: number;
  uptimeSec: number;
  restarts: number;
  lastError: string;
}

interface UsqueStateView {
  settings: UsqueSettingsView;
  device: UsqueDeviceView;
  process: SidecarProcessStatus;
  configPath: string;
  outboundPresent: boolean;
}

interface ProbeResult {
  reachable: boolean;
  authOk: boolean;
  delayMs: number;
  address: string;
  error?: string;
}

interface ScoutCandidate {
  endpoint: string;
  transport: string;
  successes: number;
  attempts: number;
  medianMs: number;
  country: string;
  colo: string;
}

interface UsqueFormValues {
  enabled: boolean;
  mode: 'socks' | 'l4-socks';
  bindHost: string;
  port: number;
  username: string;
  password: string;
  clearPassword: boolean;
  sni: string;
  connectPort: number;
  endpointV4: string;
  endpointV6: string;
  useIPv6: boolean;
  useHTTP2: boolean;
  alwaysReconnect: boolean;
  noTunnelIPv4: boolean;
  noTunnelIPv6: boolean;
  outboundTag: string;
}

const DEFAULT_VALUES: UsqueFormValues = {
  enabled: false,
  mode: 'socks',
  bindHost: '127.0.0.1',
  port: 10810,
  username: '',
  password: '',
  clearPassword: false,
  sni: 'zt-masque.cloudflareclient.com',
  connectPort: 443,
  endpointV4: '',
  endpointV6: '',
  useIPv6: false,
  useHTTP2: false,
  alwaysReconnect: true,
  noTunnelIPv4: false,
  noTunnelIPv6: false,
  outboundTag: 'usque-zt',
};

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };

export default function UsqueModal({ open, onClose, onSynced }: UsqueModalProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState('');
  const [actionError, setActionError] = useState('');
  const [state, setState] = useState<UsqueStateView | null>(null);
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [jwtInput, setJwtInput] = useState('');
  const [deviceName, setDeviceName] = useState('');
  const [acceptTos, setAcceptTos] = useState(true);
  const [regenKey, setRegenKey] = useState(false);
  const [scoutProfile, setScoutProfile] = useState<'team' | 'consumer'>('team');
  const [scoutFamily, setScoutFamily] = useState<'4' | '6' | 'both'>('4');
  const [scoutTransport, setScoutTransport] = useState<'quic' | 'http2' | 'both'>('both');
  const [scoutEndpoints, setScoutEndpoints] = useState('');
  const [scoutResults, setScoutResults] = useState<ScoutCandidate[]>([]);

  const methods = useForm<UsqueFormValues>({ defaultValues: DEFAULT_VALUES });

  const applyState = useCallback(
    (next: UsqueStateView) => {
      setState(next);
      methods.reset({
        enabled: next.settings.enabled,
        mode: next.settings.mode,
        bindHost: next.settings.bindHost || '127.0.0.1',
        port: next.settings.port || 10810,
        username: next.settings.username || '',
        password: '',
        clearPassword: false,
        sni: next.settings.sni || 'zt-masque.cloudflareclient.com',
        connectPort: next.settings.connectPort || 443,
        endpointV4: next.settings.endpointV4 || '',
        endpointV6: next.settings.endpointV6 || '',
        useIPv6: next.settings.useIPv6,
        useHTTP2: next.settings.useHTTP2,
        alwaysReconnect: next.settings.alwaysReconnect,
        noTunnelIPv4: next.settings.noTunnelIPv4,
        noTunnelIPv6: next.settings.noTunnelIPv6,
        outboundTag: next.settings.outboundTag || 'usque-zt',
      });
    },
    [methods],
  );

  const fetchState = useCallback(async () => {
    setLoading(true);
    try {
      const msg = await HttpUtil.post<UsqueStateView>('/panel/api/xray/usque/data');
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setLoading(false);
    }
  }, [applyState, messageApi, t]);

  const fetchLogs = useCallback(async () => {
    try {
      const msg = await HttpUtil.post<string[]>('/panel/api/xray/usque/logs');
      if (msg?.success && Array.isArray(msg.obj)) {
        setLogs(msg.obj);
      }
    } catch {
      // Ignore background log refresh errors.
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    let active = true;
    void Promise.all([
      HttpUtil.post<UsqueStateView>('/panel/api/xray/usque/data'),
      HttpUtil.post<string[]>('/panel/api/xray/usque/logs'),
    ])
      .then(([stateMsg, logsMsg]) => {
        if (!active) return;
        if (stateMsg?.success && stateMsg.obj) {
          setActionError('');
          applyState(stateMsg.obj);
        } else if (stateMsg) {
          reportActionFailure(stateMsg, t('somethingWentWrong'), setActionError, messageApi);
        }
        if (logsMsg?.success && Array.isArray(logsMsg.obj)) setLogs(logsMsg.obj);
      })
      .catch((err) => {
        if (!active) return;
        reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
      });
    return () => {
      active = false;
    };
  }, [open, applyState, messageApi, t]);

  function handleClose() {
    setJwtInput('');
    setProbe(null);
    setActionError('');
    onClose();
  }

  function handleInvalidSubmit(errors: FieldErrors<UsqueFormValues>) {
    const errMsg = extractFirstFormError(errors) || t('somethingWentWrong');
    setActionError(errMsg);
    messageApi.error(errMsg);
  }

  async function saveSettings(values: UsqueFormValues) {
    setActionError('');
    setBusyAction('save');
    try {
      const msg = await HttpUtil.post<UsqueStateView>(
        '/panel/api/xray/usque/save',
        {
          enabled: Boolean(values.enabled),
          mode: values.mode || 'socks',
          bindHost: (values.bindHost ?? '').trim() || '127.0.0.1',
          port: values.port == null ? 10810 : Number(values.port),
          username: (values.username ?? '').trim(),
          password: values.password ?? '',
          clearPassword: Boolean(values.clearPassword),
          sni: (values.sni ?? '').trim() || 'zt-masque.cloudflareclient.com',
          connectPort: values.connectPort == null ? 443 : Number(values.connectPort),
          endpointV4: (values.endpointV4 ?? '').trim(),
          endpointV6: (values.endpointV6 ?? '').trim(),
          useIPv6: Boolean(values.useIPv6),
          useHTTP2: Boolean(values.useHTTP2),
          alwaysReconnect: Boolean(values.alwaysReconnect),
          noTunnelIPv4: Boolean(values.noTunnelIPv4),
          noTunnelIPv6: Boolean(values.noTunnelIPv6),
          outboundTag: (values.outboundTag ?? '').trim() || 'usque-zt',
        },
        JSON_HEADERS,
      );
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        messageApi.success(t('pages.xray.usque.saved'));
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  const handleSaveSubmit = methods.handleSubmit(saveSettings, handleInvalidSubmit);

  async function runAction(action: 'start' | 'stop' | 'restart') {
    setActionError('');
    setBusyAction(action);
    try {
      const msg = await HttpUtil.post<UsqueStateView>(`/panel/api/xray/usque/${action}`);
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        await fetchLogs();
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  async function runProbe() {
    setActionError('');
    setBusyAction('probe');
    try {
      const msg = await HttpUtil.post<ProbeResult>('/panel/api/xray/usque/probe');
      if (msg?.success && msg.obj) {
        setProbe(msg.obj);
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  async function runRegister() {
    setActionError('');
    setBusyAction('register');
    try {
      const msg = await HttpUtil.post<UsqueStateView>(
        '/panel/api/xray/usque/register',
        { jwt: jwtInput, deviceName, acceptTos },
        JSON_HEADERS,
      );
      if (msg?.success && msg.obj) {
        setJwtInput('');
        applyState(msg.obj);
        messageApi.success(t('pages.xray.usque.registered'));
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  async function runEnroll() {
    setActionError('');
    setBusyAction('enroll');
    try {
      const msg = await HttpUtil.post<UsqueStateView>(
        '/panel/api/xray/usque/enroll',
        { deviceName, regenKey },
        JSON_HEADERS,
      );
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        messageApi.success(t('pages.xray.usque.enrolled'));
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  async function runScout() {
    setActionError('');
    setBusyAction('scout');
    try {
      const msg = await HttpUtil.post<ScoutCandidate[]>(
        '/panel/api/xray/usque/scout',
        {
          profile: scoutProfile,
          family: scoutFamily,
          transport: scoutTransport,
          endpoints: scoutEndpoints,
          sni: methods.getValues('sni'),
        },
        JSON_HEADERS,
      );
      if (msg?.success && Array.isArray(msg.obj)) {
        setScoutResults(msg.obj);
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  async function applyScout(item: ScoutCandidate) {
    setActionError('');
    setBusyAction('applyEndpoint');
    try {
      const msg = await HttpUtil.post<UsqueStateView>(
        '/panel/api/xray/usque/applyEndpoint',
        { endpoint: item.endpoint, useHTTP2: item.transport === 'http2' },
        JSON_HEADERS,
      );
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        messageApi.success(t('pages.xray.usque.endpointApplied'));
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  async function syncOutbound() {
    setActionError('');
    setBusyAction('sync');
    try {
      const msg = await HttpUtil.post<{ address: string }>('/panel/api/xray/usque/syncOutbound');
      if (msg?.success) {
        await fetchState();
        onSynced?.();
        messageApi.success(t('pages.xray.usque.outboundSynced'));
      } else {
        reportActionFailure(msg, t('somethingWentWrong'), setActionError, messageApi);
      }
    } catch (err) {
      reportThrownError(err, t('somethingWentWrong'), setActionError, messageApi);
    } finally {
      setBusyAction('');
    }
  }

  const proc = state?.process;
  const dev = state?.device;

  return (
    <>
      {messageContextHolder}
      <Modal
        open={open}
        title={t('pages.xray.usque.title')}
        width={760}
        footer={null}
        onCancel={handleClose}
      >
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          <Space wrap>
            <Tag color={proc?.running ? 'success' : 'default'}>
              {proc?.running ? t('pages.xray.sidecar.running') : t('pages.xray.sidecar.stopped')}
            </Tag>
            <Tag color={proc?.binaryFound ? 'blue' : 'error'}>
              {proc?.binaryFound
                ? t('pages.xray.sidecar.binaryReady')
                : t('pages.xray.sidecar.binaryMissing')}
            </Tag>
            <Tag color={dev?.registered ? 'green' : 'warning'}>
              {dev?.registered
                ? `${t('pages.xray.usque.deviceReady')} (${dev.ipv4 || ''})`
                : t('pages.xray.usque.unregistered')}
            </Tag>
            {state?.outboundPresent && (
              <Tag color="cyan">{t('pages.xray.sidecar.outboundSyncedTag')}</Tag>
            )}
            {proc?.running && proc.pid > 0 && (
              <Typography.Text type="secondary">
                PID {proc.pid} · {proc.uptimeSec}s · {t('pages.xray.sidecar.restarts')}{' '}
                {proc.restarts}
              </Typography.Text>
            )}
          </Space>

          {!proc?.binaryFound && proc?.binaryPath && (
            <Alert
              type="warning"
              showIcon
              title={t('pages.xray.sidecar.binaryMissingDetail', { path: proc.binaryPath })}
            />
          )}
          {proc?.lastError && <Alert type="error" showIcon title={proc.lastError} />}
          {actionError && (
            <Alert
              type="error"
              showIcon
              closable={{ onClose: () => setActionError('') }}
              title={actionError}
            />
          )}
          {dev?.registered && (
            <Typography.Text type="secondary">
              {t('pages.xray.usque.tunnelSummary', {
                id: dev.deviceId || '-',
                ipv4: dev.ipv4 || '-',
                ipv6: dev.ipv6 || '-',
              })}
            </Typography.Text>
          )}

          <Space wrap>
            <Button
              type="primary"
              icon={<PlayCircleOutlined aria-hidden />}
              loading={busyAction === 'start'}
              disabled={loading || !dev?.registered || !proc?.binaryFound}
              onClick={() => void runAction('start')}
            >
              {t('pages.xray.sidecar.start')}
            </Button>
            <Button
              danger
              icon={<PoweroffOutlined aria-hidden />}
              loading={busyAction === 'stop'}
              disabled={loading || !proc?.running}
              onClick={() => void runAction('stop')}
            >
              {t('pages.xray.sidecar.stop')}
            </Button>
            <Button
              icon={<ReloadOutlined aria-hidden />}
              loading={busyAction === 'restart'}
              disabled={loading || !dev?.registered || !proc?.binaryFound}
              onClick={() => void runAction('restart')}
            >
              {t('pages.xray.sidecar.restart')}
            </Button>
            <Button
              icon={<ApiOutlined aria-hidden />}
              loading={busyAction === 'probe'}
              onClick={() => void runProbe()}
            >
              {t('pages.xray.sidecar.probe')}
            </Button>
            <Button
              icon={<SyncOutlined aria-hidden />}
              loading={busyAction === 'sync'}
              onClick={() => void syncOutbound()}
            >
              {t('pages.xray.sidecar.syncOutbound')}
            </Button>
          </Space>

          {probe && (
            <Alert
              type={probe.reachable && probe.authOk ? 'success' : 'error'}
              showIcon
              title={
                probe.reachable && probe.authOk
                  ? `${probe.address} · SOCKS5 OK (${probe.delayMs} ms)`
                  : `${probe.address} · ${probe.error || 'Probe failed'}`
              }
            />
          )}

          <Collapse
            size="small"
            items={[
              {
                key: 'register',
                label: t('pages.xray.usque.registrationSection'),
                children: (
                  <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                    <Alert type="info" showIcon title={t('pages.xray.usque.jwtHint')} />
                    <Input.Password
                      autoComplete="new-password"
                      aria-label={t('pages.xray.usque.jwtPlaceholder')}
                      value={jwtInput}
                      onChange={(e) => setJwtInput(e.target.value)}
                      placeholder={t('pages.xray.usque.jwtPlaceholder')}
                    />
                    <Space wrap>
                      <Input
                        aria-label={t('pages.xray.usque.deviceNamePlaceholder')}
                        value={deviceName}
                        onChange={(e) => setDeviceName(e.target.value)}
                        placeholder={t('pages.xray.usque.deviceNamePlaceholder')}
                        style={{ width: 220 }}
                      />
                      <Space>
                        <Switch
                          aria-label={t('pages.xray.usque.acceptTos')}
                          checked={acceptTos}
                          onChange={setAcceptTos}
                        />
                        <span>{t('pages.xray.usque.acceptTos')}</span>
                      </Space>
                      <Button
                        type="primary"
                        loading={busyAction === 'register'}
                        onClick={() => void runRegister()}
                      >
                        {t('pages.xray.usque.registerBtn')}
                      </Button>
                    </Space>
                    {dev?.registered && (
                      <Space wrap>
                        <Space>
                          <Switch
                            aria-label={t('pages.xray.usque.regenKey')}
                            checked={regenKey}
                            onChange={setRegenKey}
                          />
                          <span>{t('pages.xray.usque.regenKey')}</span>
                        </Space>
                        <Button loading={busyAction === 'enroll'} onClick={() => void runEnroll()}>
                          {t('pages.xray.usque.enrollBtn')}
                        </Button>
                      </Space>
                    )}
                  </Space>
                ),
              },
              {
                key: 'scout',
                label: t('pages.xray.usque.scoutSection'),
                children: (
                  <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                    <Space wrap>
                      <Select
                        aria-label="Scout Profile"
                        value={scoutProfile}
                        onChange={setScoutProfile}
                        style={{ width: 130 }}
                        options={[
                          { value: 'team', label: 'Zero Trust' },
                          { value: 'consumer', label: 'Consumer' },
                        ]}
                      />
                      <Select
                        aria-label="Scout IP Family"
                        value={scoutFamily}
                        onChange={setScoutFamily}
                        style={{ width: 100 }}
                        options={[
                          { value: '4', label: 'IPv4' },
                          { value: '6', label: 'IPv6' },
                          { value: 'both', label: 'Dual' },
                        ]}
                      />
                      <Select
                        aria-label="Scout Transport"
                        value={scoutTransport}
                        onChange={setScoutTransport}
                        style={{ width: 110 }}
                        options={[
                          { value: 'both', label: 'QUIC+H2' },
                          { value: 'quic', label: 'QUIC' },
                          { value: 'http2', label: 'HTTP/2' },
                        ]}
                      />
                      <Input
                        aria-label="Scout Endpoints"
                        value={scoutEndpoints}
                        onChange={(e) => setScoutEndpoints(e.target.value)}
                        placeholder="162.159.198.1,..."
                        style={{ width: 200 }}
                      />
                      <Button
                        icon={<SearchOutlined aria-hidden />}
                        loading={busyAction === 'scout'}
                        disabled={!dev?.registered}
                        onClick={() => void runScout()}
                      >
                        {t('pages.xray.usque.runScout')}
                      </Button>
                    </Space>
                    {scoutResults.length > 0 && (
                      <Table<ScoutCandidate>
                        size="small"
                        rowKey={(r) => `${r.endpoint}-${r.transport}`}
                        pagination={false}
                        dataSource={scoutResults.slice(0, 8)}
                        columns={[
                          { title: 'Endpoint', dataIndex: 'endpoint' },
                          { title: 'Proto', dataIndex: 'transport' },
                          {
                            title: 'OK',
                            render: (_, r) => `${r.successes}/${r.attempts}`,
                          },
                          {
                            title: 'Median',
                            render: (_, r) => `${r.medianMs.toFixed(1)} ms`,
                          },
                          {
                            title: 'Colo',
                            render: (_, r) =>
                              `${r.country || '-'} ${r.colo ? `(${r.colo})` : ''}`.trim(),
                          },
                          {
                            title: '',
                            render: (_, r) => (
                              <Button
                                size="small"
                                disabled={r.successes === 0}
                                loading={busyAction === 'applyEndpoint'}
                                onClick={() => void applyScout(r)}
                              >
                                {t('pages.xray.usque.useEndpoint')}
                              </Button>
                            ),
                          },
                        ]}
                      />
                    )}
                  </Space>
                ),
              },
              {
                key: 'logs',
                label: t('pages.xray.sidecar.logsSection'),
                children: (
                  <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                    <Button size="small" onClick={() => void fetchLogs()}>
                      {t('refresh')}
                    </Button>
                    <Input.TextArea
                      readOnly
                      aria-label={t('pages.xray.sidecar.logsSection')}
                      rows={6}
                      value={logs.join('\n') || t('pages.xray.sidecar.noLogs')}
                    />
                  </Space>
                ),
              },
            ]}
          />

          <Divider className="zero-margin">{t('pages.xray.warp.settings')}</Divider>

          <FormProvider {...methods}>
            <Form
              colon={false}
              labelCol={{ md: { span: 7 } }}
              wrapperCol={{ md: { span: 17 } }}
              onFinish={() => void handleSaveSubmit()}
            >
              <FormField name="enabled" label={t('enable')} valueProp="checked">
                <Switch />
              </FormField>
              <FormField name="mode" label={t('pages.xray.usque.mode')}>
                <Select
                  options={[
                    { value: 'socks', label: 'socks (TCP + UDP / MASQUE)' },
                    { value: 'l4-socks', label: 'l4-socks (TCP-only direct HTTP/3)' },
                  ]}
                />
              </FormField>
              <FormField
                name="bindHost"
                label={t('pages.xray.sidecar.bindHost')}
                rules={{
                  validate: (val: string) =>
                    isValidLoopbackHost(val ?? '') || 'Bind address must be 127.0.0.1 or ::1',
                }}
              >
                <Select
                  options={[
                    { value: '127.0.0.1', label: '127.0.0.1 (Loopback IPv4)' },
                    { value: '::1', label: '::1 (Loopback IPv6)' },
                  ]}
                />
              </FormField>
              <FormField
                name="port"
                label={t('pages.xray.sidecar.port')}
                rules={{
                  validate: (val: number | null | undefined) => {
                    if (val == null) return 'Port is required';
                    return (
                      (Number.isInteger(val) && val >= 1 && val <= 65535) || 'Port must be 1-65535'
                    );
                  },
                }}
              >
                <InputNumber min={1} max={65535} style={{ width: 140 }} />
              </FormField>
              <FormField
                name="outboundTag"
                label={t('pages.xray.sidecar.outboundTag')}
                rules={{
                  validate: (val: string) =>
                    Boolean((val ?? '').trim()) || 'Outbound tag is required',
                }}
              >
                <Input placeholder="usque-zt" />
              </FormField>
              <FormField
                name="sni"
                label="SNI"
                rules={{
                  validate: (val: string) => {
                    const trimmed = (val ?? '').trim();
                    if (!trimmed) return 'SNI is required';
                    return !/[\s/\\]/.test(trimmed) || 'Invalid SNI hostname';
                  },
                }}
              >
                <Input placeholder="zt-masque.cloudflareclient.com" />
              </FormField>
              <FormField
                name="connectPort"
                label={t('pages.xray.usque.connectPort')}
                rules={{
                  validate: (val: number | null | undefined) => {
                    if (val == null) return 'MASQUE port is required';
                    return (
                      (Number.isInteger(val) && val >= 1 && val <= 65535) ||
                      'MASQUE port must be 1-65535'
                    );
                  },
                }}
              >
                <Select
                  options={[
                    { value: 443, label: '443' },
                    { value: 500, label: '500' },
                    { value: 4500, label: '4500' },
                  ]}
                />
              </FormField>
              <FormField
                name="endpointV4"
                label={t('pages.xray.usque.endpointV4')}
                rules={{
                  validate: (val: string) => {
                    const trimmed = (val ?? '').trim();
                    if (!trimmed) return true;
                    return isValidIPv4(trimmed) || 'Endpoint IPv4 must be a valid IPv4 address';
                  },
                }}
              >
                <Input placeholder="162.159.198.1" />
              </FormField>
              <FormField
                name="endpointV6"
                label={t('pages.xray.usque.endpointV6')}
                rules={{
                  validate: (val: string) => {
                    const trimmed = (val ?? '').trim();
                    if (!trimmed) return true;
                    return isValidIPv6(trimmed) || 'Endpoint IPv6 must be a valid IPv6 address';
                  },
                }}
              >
                <Input placeholder="2606:4700:103::1" />
              </FormField>
              <FormField name="username" label={t('username')}>
                <Input autoComplete="off" />
              </FormField>
              <FormField
                name="password"
                label={t('password')}
                rules={{
                  validate: (val: string) => {
                    const hasUser = Boolean((methods.getValues('username') ?? '').trim());
                    if (hasUser && !val && !state?.settings.hasPassword) {
                      return 'Password is required when proxy username is configured';
                    }
                    return true;
                  },
                }}
              >
                <Input.Password
                  autoComplete="new-password"
                  placeholder={
                    state?.settings.hasPassword ? t('pages.xray.sidecar.passwordSetHint') : ''
                  }
                />
              </FormField>
              <FormField name="useIPv6" label={t('pages.xray.usque.useIPv6')} valueProp="checked">
                <Switch />
              </FormField>
              <FormField name="useHTTP2" label={t('pages.xray.usque.useHTTP2')} valueProp="checked">
                <Switch />
              </FormField>
              <FormField
                name="alwaysReconnect"
                label={t('pages.xray.usque.alwaysReconnect')}
                valueProp="checked"
              >
                <Switch />
              </FormField>
              <Form.Item wrapperCol={{ md: { offset: 7, span: 17 } }}>
                <Button type="primary" htmlType="submit" loading={busyAction === 'save'}>
                  {t('save')}
                </Button>
              </Form.Item>
            </Form>
          </FormProvider>
        </Space>
      </Modal>
    </>
  );
}
