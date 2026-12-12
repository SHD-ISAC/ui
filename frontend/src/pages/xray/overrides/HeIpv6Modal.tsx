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

import { HttpUtil } from '@/utils';
import { FormField } from '@/components/form/rhf';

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

export default function HeIpv6Modal({ open, onClose, onSynced }: HeIpv6ModalProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState('');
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
      }
    } finally {
      setLoading(false);
    }
  }, [applyState]);

  const fetchLogs = useCallback(async () => {
    const msg = await HttpUtil.post<string[]>('/panel/api/xray/he-ipv6/logs');
    if (msg?.success && Array.isArray(msg.obj)) {
      setLogs(msg.obj);
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    let active = true;
    void Promise.all([
      HttpUtil.post<HeIpv6StateView>('/panel/api/xray/he-ipv6/data'),
      HttpUtil.post<string[]>('/panel/api/xray/he-ipv6/logs'),
    ]).then(([stateMsg, logsMsg]) => {
      if (!active) return;
      if (stateMsg?.success && stateMsg.obj) applyState(stateMsg.obj);
      if (logsMsg?.success && Array.isArray(logsMsg.obj)) setLogs(logsMsg.obj);
    });
    return () => {
      active = false;
    };
  }, [open, applyState]);

  function handleClose() {
    setProbe(null);
    onClose();
  }

  async function saveSettings(values: HeIpv6FormValues) {
    setBusyAction('save');
    try {
      const prefixes = values.prefixesText
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const msg = await HttpUtil.post<HeIpv6StateView>(
        '/panel/api/xray/he-ipv6/save',
        {
          enabled: values.enabled,
          serverIpv4: values.serverIpv4,
          localIpv4: values.localIpv4,
          prefixes,
          mtu: values.mtu,
          bindHost: values.bindHost,
          port: values.port,
          username: values.username,
          password: values.password,
          sessionId: values.sessionId,
          sessionTtlMins: values.sessionTtlMins,
        },
        JSON_HEADERS,
      );
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        messageApi.success(t('pages.xray.heIpv6.saved'));
      }
    } finally {
      setBusyAction('');
    }
  }

  async function runAction(action: 'start' | 'stop' | 'restart' | 'rotatePassword') {
    setBusyAction(action);
    try {
      const msg = await HttpUtil.post<HeIpv6StateView>(`/panel/api/xray/he-ipv6/${action}`);
      if (msg?.success && msg.obj) {
        applyState(msg.obj);
        await fetchLogs();
        if (action === 'rotatePassword') {
          messageApi.success(t('pages.xray.heIpv6.passwordRotated'));
        }
      }
    } finally {
      setBusyAction('');
    }
  }

  async function runProbe() {
    setBusyAction('probe');
    try {
      const msg = await HttpUtil.post<ProbeResult>('/panel/api/xray/he-ipv6/probe');
      if (msg?.success && msg.obj) {
        setProbe(msg.obj);
      }
    } finally {
      setBusyAction('');
    }
  }

  async function syncOutbounds() {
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
      }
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
            message={t('pages.xray.heIpv6.ipv6OnlyWarning')}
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
            <Alert key={err} type="error" showIcon message={err} />
          ))}
          {pre?.warnings?.map((warn) => (
            <Alert key={warn} type="warning" showIcon message={warn} />
          ))}
          {proc?.lastError && <Alert type="error" showIcon message={proc.lastError} />}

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
              message={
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
              onFinish={(vals: HeIpv6FormValues) => void saveSettings(vals)}
            >
              <FormField name="enabled" label={t('enable')} valueProp="checked">
                <Switch />
              </FormField>
              <FormField name="serverIpv4" label={t('pages.xray.heIpv6.serverIpv4')}>
                <Input placeholder="216.66.80.30" />
              </FormField>
              <FormField name="localIpv4" label={t('pages.xray.heIpv6.localIpv4')}>
                <Input placeholder="Optional NAT local IPv4" />
              </FormField>
              <FormField name="prefixesText" label={t('pages.xray.heIpv6.prefixes')}>
                <Input.TextArea
                  rows={3}
                  placeholder={'2001:470:1f00:abcd::/64\n2001:470:abcd::/48'}
                />
              </FormField>
              <FormField name="mtu" label="MTU">
                <InputNumber min={1280} max={65535} style={{ width: 140 }} />
              </FormField>
              <FormField name="bindHost" label={t('pages.xray.sidecar.bindHost')}>
                <Select
                  options={[
                    { value: '127.0.0.1', label: '127.0.0.1 (Loopback IPv4)' },
                    { value: '::1', label: '::1 (Loopback IPv6)' },
                  ]}
                />
              </FormField>
              <FormField name="port" label={t('pages.xray.sidecar.port')}>
                <InputNumber min={1} max={65535} style={{ width: 140 }} />
              </FormField>
              <FormField
                name="username"
                label={t('username')}
                extra={t('pages.xray.heIpv6.usernameRule')}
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
              <FormField name="sessionId" label={t('pages.xray.heIpv6.sessionId')}>
                <Input placeholder="main" />
              </FormField>
              <FormField name="sessionTtlMins" label={t('pages.xray.heIpv6.sessionTtlMins')}>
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
