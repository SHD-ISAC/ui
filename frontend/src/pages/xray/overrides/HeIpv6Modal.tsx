import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Button,
  Checkbox,
  Collapse,
  Divider,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  ApiOutlined,
  KeyOutlined,
  PlayCircleOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  SyncOutlined,
} from '@ant-design/icons';
import { FormProvider, useForm } from 'react-hook-form';
import type { FieldErrors } from 'react-hook-form';

import { HttpUtil } from '@/utils';
import { FormField } from '@/components/form/rhf';
import {
  extractFirstFormError,
  isValidIPv4,
  isValidIPv6Prefix,
  isValidLoopbackHost,
  reportActionFailure,
  reportThrownError,
  splitPrefixesText,
} from './sidecarFormUtils';

interface HeIpv6ModalProps {
  open: boolean;
  onClose: () => void;
  onSynced?: () => void;
}

interface HeIpv6SettingsView {
  enabled: boolean;
  serverIpv4: string;
  localIpv4: string;
  prefixes: string[];
  mtu: number;
  bindHost: string;
  port: number;
  username: string;
  hasPassword: boolean;
  has48Prefix: boolean;
  sessionId: string;
  sessionTtlMins: number;
}

interface PreflightReport {
  os: string;
  isRoot: boolean;
  binaryPath: string;
  binaryFound: boolean;
  capNetRawEffective: boolean;
  capNetRawBounding: boolean;
  noNewPrivs: boolean;
  binaryCapNetRaw: boolean;
  canStart: boolean;
  sitModuleLoaded: boolean;
  firewallHints: string[];
  warnings: string[];
  errors: string[];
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

interface HeIpv6StateView {
  settings: HeIpv6SettingsView;
  preflight: PreflightReport;
  process: SidecarProcessStatus;
  configPath: string;
  syncedTags: string[];
  stickyUsername: string;
  cidr64Username: string;
  rotateUsername: string;
}

interface ProbeResult {
  reachable: boolean;
  authOk: boolean;
  delayMs: number;
  address: string;
  error?: string;
}

interface HeIpv6FormValues {
  enabled: boolean;
  serverIpv4: string;
  localIpv4: string;
  prefixesText: string;
  mtu: number;
  bindHost: string;
  port: number;
  username: string;
  password: string;
  sessionId: string;
  sessionTtlMins: number;
}

const DEFAULT_VALUES: HeIpv6FormValues = {
  enabled: false,
  serverIpv4: '',
  localIpv4: '',
  prefixesText: '',
  mtu: 1480,
  bindHost: '127.0.0.1',
  port: 10800,
  username: 'hepool',
  password: '',
  sessionId: 'main',
  sessionTtlMins: 0,
};

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };
const HE_RESERVED_TOKENS = ['-session-', '-ttl-', '-cidr-', '-ip-'];

export default function HeIpv6Modal({ open, onClose, onSynced }: HeIpv6ModalProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState('');
  const [actionError, setActionError] = useState('');
  const [state, setState] = useState<HeIpv6StateView | null>(null);
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [selectedPresets, setSelectedPresets] = useState<string[]>(['sticky', 'rotate']);

  const methods = useForm<HeIpv6FormValues>({ defaultValues: DEFAULT_VALUES });

  const applyState = useCallback(
    (next: HeIpv6StateView) => {
      setState(next);
      methods.reset({
        enabled: next.settings.enabled,
        serverIpv4: next.settings.serverIpv4 || '',
        localIpv4: next.settings.localIpv4 || '',
        prefixesText: (next.settings.prefixes || []).join('\n'),
        mtu: next.settings.mtu || 1480,
        bindHost: next.settings.bindHost || '127.0.0.1',
        port: next.settings.port || 10800,
        username: next.settings.username || 'hepool',
        password: '',
        sessionId: next.settings.sessionId || 'main',
        sessionTtlMins: next.settings.sessionTtlMins || 0,
      });
      setSelectedPresets(
        next.settings.has48Prefix ? ['sticky', 'cidr64', 'rotate'] : ['sticky', 'rotate'],
      );
    },
    [methods],
  );

  const fetchState = useCallback(async () => {
    setLoading(true);
    try {
      const msg = await HttpUtil.post<HeIpv6StateView>('/panel/api/xray/he-ipv6/data');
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
      const msg = await HttpUtil.post<string[]>('/panel/api/xray/he-ipv6/logs');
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
      HttpUtil.post<HeIpv6StateView>('/panel/api/xray/he-ipv6/data'),
      HttpUtil.post<string[]>('/panel/api/xray/he-ipv6/logs'),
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
    setProbe(null);
    setActionError('');
    onClose();
  }

  function handleInvalidSubmit(errors: FieldErrors<HeIpv6FormValues>) {
    const errMsg = extractFirstFormError(errors) || t('somethingWentWrong');
    setActionError(errMsg);
    messageApi.error(errMsg);
  }

  async function saveSettings(values: HeIpv6FormValues) {
    setActionError('');
    setBusyAction('save');
    try {
      const prefixes = splitPrefixesText(values.prefixesText ?? '');
      const msg = await HttpUtil.post<HeIpv6StateView>(
        '/panel/api/xray/he-ipv6/save',
        {
          enabled: Boolean(values.enabled),
          serverIpv4: (values.serverIpv4 ?? '').trim(),
          localIpv4: (values.localIpv4 ?? '').trim(),
          prefixes,
          mtu: values.mtu == null ? 0 : Number(values.mtu),
          bindHost: (values.bindHost ?? '').trim() || '127.0.0.1',
          port: values.port == null ? 10800 : Number(values.port),
          username: (values.username ?? '').trim() || 'hepool',
          password: values.password ?? '',
          sessionId: (values.sessionId ?? '').trim() || 'main',
          sessionTtlMins: values.sessionTtlMins == null ? 0 : Number(values.sessionTtlMins),
        },
        JSON_HEADERS,
      );
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        messageApi.success(t('pages.xray.heIpv6.saved'));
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

  async function runAction(action: 'start' | 'stop' | 'restart' | 'rotatePassword') {
    setActionError('');
    setBusyAction(action);
    try {
      const msg = await HttpUtil.post<HeIpv6StateView>(`/panel/api/xray/he-ipv6/${action}`);
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        await fetchLogs();
        if (action === 'rotatePassword') {
          messageApi.success(t('pages.xray.heIpv6.passwordRotated'));
        }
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
      const msg = await HttpUtil.post<ProbeResult>('/panel/api/xray/he-ipv6/probe');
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

  async function syncOutbounds() {
    setActionError('');
    setBusyAction('sync');
    try {
      const msg = await HttpUtil.post<{ tags: string[] }>(
        '/panel/api/xray/he-ipv6/syncOutbound',
        { presets: selectedPresets },
        JSON_HEADERS,
      );
      if (msg?.success) {
        await fetchState();
        onSynced?.();
        messageApi.success(t('pages.xray.heIpv6.outboundsSynced'));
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
  const pre = state?.preflight;

  return (
    <>
      {messageContextHolder}
      <Modal
        open={open}
        title={t('pages.xray.heIpv6.title')}
        width={780}
        footer={null}
        onCancel={handleClose}
      >
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          <Alert
            type="warning"
            showIcon
            title={t('pages.xray.heIpv6.ipv6OnlyWarning')}
            description={t('pages.xray.heIpv6.routingGuardNotice')}
          />

          <Space wrap>
            <Tag color={proc?.running ? 'success' : 'default'}>
              {proc?.running ? t('pages.xray.sidecar.running') : t('pages.xray.sidecar.stopped')}
            </Tag>
            <Tag color={pre?.canStart ? 'green' : 'error'}>
              {pre?.canStart
                ? t('pages.xray.heIpv6.preflightReady')
                : t('pages.xray.heIpv6.preflightBlocked')}
            </Tag>
            <Tag color={pre?.capNetRawEffective ? 'blue' : 'warning'}>
              CAP_NET_RAW CapEff: {pre?.capNetRawEffective ? 'yes' : 'no'}
            </Tag>
            {pre?.sitModuleLoaded && (
              <Tag color="warning">{t('pages.xray.heIpv6.sitLoadedTag')}</Tag>
            )}
            {(state?.syncedTags?.length || 0) > 0 && (
              <Tag color="cyan">
                {t('pages.xray.sidecar.outboundSyncedTag')}: {state?.syncedTags.join(', ')}
              </Tag>
            )}
          </Space>

          {pre?.errors?.map((err) => (
            <Alert key={err} type="error" showIcon title={err} />
          ))}
          {pre?.warnings?.map((warn) => (
            <Alert key={warn} type="warning" showIcon title={warn} />
          ))}
          {proc?.lastError && <Alert type="error" showIcon title={proc.lastError} />}
          {actionError && (
            <Alert
              type="error"
              showIcon
              closable={{ onClose: () => setActionError('') }}
              title={actionError}
            />
          )}

          <Space wrap>
            <Button
              type="primary"
              icon={<PlayCircleOutlined aria-hidden />}
              loading={busyAction === 'start'}
              disabled={loading || !pre?.canStart}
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
              disabled={loading || !pre?.canStart}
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
              icon={<KeyOutlined aria-hidden />}
              loading={busyAction === 'rotatePassword'}
              onClick={() => void runAction('rotatePassword')}
            >
              {t('pages.xray.heIpv6.rotatePassword')}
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
                key: 'presets',
                label: t('pages.xray.heIpv6.outboundPresetsSection'),
                children: (
                  <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                    <Checkbox.Group
                      value={selectedPresets}
                      onChange={(vals) => setSelectedPresets(vals as string[])}
                    >
                      <Space orientation="vertical">
                        <Checkbox value="sticky">
                          he-ipv6-sticky ({state?.stickyUsername || 'hepool-session-main'})
                        </Checkbox>
                        <Checkbox value="cidr64" disabled={!state?.settings.has48Prefix}>
                          he-ipv6-cidr64 ({state?.cidr64Username || 'hepool-cidr-64'}) —{' '}
                          {t('pages.xray.heIpv6.requires48Hint')}
                        </Checkbox>
                        <Checkbox value="rotate">
                          he-ipv6-rotate ({state?.rotateUsername || 'hepool'})
                        </Checkbox>
                      </Space>
                    </Checkbox.Group>
                    <Button
                      type="primary"
                      icon={<SyncOutlined aria-hidden />}
                      loading={busyAction === 'sync'}
                      onClick={() => void syncOutbounds()}
                    >
                      {t('pages.xray.heIpv6.syncOutboundsBtn')}
                    </Button>
                  </Space>
                ),
              },
              {
                key: 'firewall',
                label: t('pages.xray.heIpv6.firewallHintsSection'),
                children: (
                  <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                    {pre?.firewallHints?.map((hint) => (
                      <Typography.Text key={hint} copyable>
                        {hint}
                      </Typography.Text>
                    ))}
                    <Typography.Text type="secondary">
                      Config: {state?.configPath || '-'}
                    </Typography.Text>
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
              <FormField
                name="serverIpv4"
                label={t('pages.xray.heIpv6.serverIpv4')}
                rules={{
                  validate: (val: string) => {
                    const trimmed = (val ?? '').trim();
                    if (!trimmed) return 'HE Server IPv4 is required';
                    return isValidIPv4(trimmed) || 'HE Server IPv4 must be a valid IPv4 address';
                  },
                }}
              >
                <Input placeholder="216.66.80.30" />
              </FormField>
              <FormField
                name="localIpv4"
                label={t('pages.xray.heIpv6.localIpv4')}
                rules={{
                  validate: (val: string) => {
                    const trimmed = (val ?? '').trim();
                    if (!trimmed) return true;
                    return isValidIPv4(trimmed) || 'Local IPv4 (NAT) must be a valid IPv4 address';
                  },
                }}
              >
                <Input placeholder="Optional NAT local IPv4" />
              </FormField>
              <FormField
                name="prefixesText"
                label={t('pages.xray.heIpv6.prefixes')}
                rules={{
                  validate: (val: string) => {
                    const list = splitPrefixesText(val ?? '');
                    if (list.length === 0) {
                      return 'At least one routed IPv6 prefix (/64 or /48) is required';
                    }
                    const invalid = list.find((item) => !isValidIPv6Prefix(item));
                    return invalid ? `Invalid IPv6 prefix: ${invalid}` : true;
                  },
                }}
              >
                <Input.TextArea
                  rows={3}
                  placeholder={'2001:470:1f00:abcd::/64\n2001:470:abcd::/48'}
                />
              </FormField>
              <FormField
                name="mtu"
                label="MTU"
                rules={{
                  validate: (val: number | null | undefined) => {
                    if (val == null || val === 0) return true;
                    return (
                      (Number.isInteger(val) && val >= 1280 && val <= 65535) ||
                      'MTU must be 0 (default 1480) or between 1280 and 65535'
                    );
                  },
                }}
              >
                <InputNumber min={0} max={65535} style={{ width: 140 }} />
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
                name="username"
                label={t('username')}
                extra={t('pages.xray.heIpv6.usernameRule')}
                rules={{
                  validate: (val: string) => {
                    const trimmed = (val ?? '').trim();
                    const reserved = HE_RESERVED_TOKENS.find((tok) => trimmed.includes(tok));
                    return reserved
                      ? `Base username must not contain reserved selector "${reserved}"`
                      : true;
                  },
                }}
              >
                <Input placeholder="hepool" autoComplete="off" />
              </FormField>
              <FormField name="password" label={t('password')}>
                <Input.Password
                  autoComplete="new-password"
                  placeholder={
                    state?.settings.hasPassword
                      ? t('pages.xray.sidecar.passwordSetHint')
                      : t('pages.xray.heIpv6.autoPasswordHint')
                  }
                />
              </FormField>
              <FormField
                name="sessionId"
                label={t('pages.xray.heIpv6.sessionId')}
                rules={{
                  validate: (val: string) => {
                    const trimmed = (val ?? '').trim();
                    const reserved = HE_RESERVED_TOKENS.find((tok) => trimmed.includes(tok));
                    return reserved ? `Session ID must not contain "${reserved}"` : true;
                  },
                }}
              >
                <Input placeholder="main" />
              </FormField>
              <FormField
                name="sessionTtlMins"
                label={t('pages.xray.heIpv6.sessionTtlMins')}
                rules={{
                  validate: (val: number | null | undefined) => {
                    if (val == null) return true;
                    return (
                      (Number.isInteger(val) && val >= 0 && val <= 10080) ||
                      'Session TTL must be between 0 and 10080 minutes'
                    );
                  },
                }}
              >
                <InputNumber min={0} max={10080} style={{ width: 140 }} />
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
