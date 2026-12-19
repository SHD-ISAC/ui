import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { HeIpv6Modal, UsqueModal } from '@/pages/xray/overrides';
import { HttpUtil } from '@/utils';
import { renderWithProviders } from './test-utils';

describe('sidecar modals', () => {
  afterEach(() => {
    vi.mocked(HttpUtil.post).mockReset();
  });

  it('renders UsqueModal state and triggers syncOutbound', async () => {
    vi.mocked(HttpUtil.post).mockImplementation((url: string) => {
      if (url === '/panel/api/xray/usque/data') {
        return Promise.resolve({
          success: true,
          msg: '',
          obj: {
            settings: {
              enabled: true,
              mode: 'socks',
              bindHost: '127.0.0.1',
              port: 10810,
              username: 'u1',
              hasPassword: true,
              sni: 'zt-masque.cloudflareclient.com',
              connectPort: 443,
              endpointV4: '162.159.198.1',
              endpointV6: '',
              useIPv6: false,
              useHTTP2: false,
              alwaysReconnect: true,
              noTunnelIPv4: false,
              noTunnelIPv6: false,
              outboundTag: 'usque-zt',
            },
            device: { registered: true, deviceId: 'dev-1', ipv4: '172.16.0.2', ipv6: '2606::2' },
            process: {
              name: 'usque',
              running: true,
              binaryPath: '/usr/local/x-ui/bin/usque-linux-amd64',
              binaryFound: true,
              pid: 4321,
              uptimeSec: 12,
              restarts: 0,
              lastError: '',
            },
            configPath: '/etc/x-ui/sidecars/usque/config.json',
            outboundPresent: true,
          },
        } as never);
      }
      if (url === '/panel/api/xray/usque/logs') {
        return Promise.resolve({ success: true, msg: '', obj: ['ready'] } as never);
      }
      if (url === '/panel/api/xray/usque/syncOutbound') {
        return Promise.resolve({
          success: true,
          msg: '',
          obj: { address: '127.0.0.1:10810' },
        } as never);
      }
      return Promise.resolve({ success: true, msg: '', obj: null } as never);
    });

    const onSynced = vi.fn();
    renderWithProviders(<UsqueModal open onClose={vi.fn()} onSynced={onSynced} />);

    await waitFor(() => {
      expect(screen.getByText(/PID 4321/)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Sync Outbound/ }));
    await waitFor(() => {
      expect(onSynced).toHaveBeenCalledOnce();
    });
  });

  it('renders HeIpv6Modal IPv6-only warning and blocked preflight state', async () => {
    vi.mocked(HttpUtil.post).mockImplementation((url: string) => {
      if (url === '/panel/api/xray/he-ipv6/data') {
        return Promise.resolve({
          success: true,
          msg: '',
          obj: {
            settings: {
              enabled: false,
              serverIpv4: '216.66.80.30',
              localIpv4: '',
              prefixes: ['2001:db8::/48'],
              mtu: 1480,
              bindHost: '127.0.0.1',
              port: 10800,
              username: 'hepool',
              hasPassword: true,
              has48Prefix: true,
              sessionId: 'main',
              sessionTtlMins: 0,
            },
            preflight: {
              os: 'linux',
              isRoot: false,
              binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
              binaryFound: true,
              capNetRawEffective: false,
              capNetRawBounding: true,
              noNewPrivs: true,
              binaryCapNetRaw: true,
              canStart: false,
              sitModuleLoaded: true,
              firewallHints: ['Allow IP protocol 41'],
              warnings: ["kernel module 'sit' is loaded"],
              errors: ['NoNewPrivileges=1 blocks file setcap elevation'],
            },
            process: {
              name: 'he-ipv6-pool',
              running: false,
              binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
              binaryFound: true,
              pid: 0,
              uptimeSec: 0,
              restarts: 0,
              lastError: '',
            },
            configPath: '/etc/x-ui/sidecars/he-ipv6-pool/config.json',
            syncedTags: [],
            stickyUsername: 'hepool-session-main',
            cidr64Username: 'hepool-cidr-64',
            rotateUsername: 'hepool',
          },
        } as never);
      }
      return Promise.resolve({ success: true, msg: '', obj: [] } as never);
    });

    renderWithProviders(<HeIpv6Modal open onClose={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText(/Pure IPv6 egress only/)).toBeTruthy();
      expect(screen.getByText(/NoNewPrivileges=1 blocks file setcap elevation/)).toBeTruthy();
    });
    const startBtn = screen.getByRole('button', { name: /^Start$/ }) as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);
  });

  it('submits HeIpv6Modal form with user-entered IPv4, /48 prefix, and blank optional fields', async () => {
    const savedPayloads: unknown[] = [];
    const baseState = {
      settings: {
        enabled: false,
        serverIpv4: '',
        localIpv4: '',
        prefixes: [],
        mtu: 1480,
        bindHost: '127.0.0.1',
        port: 10800,
        username: 'hepool',
        hasPassword: false,
        has48Prefix: false,
        sessionId: 'main',
        sessionTtlMins: 0,
      },
      preflight: {
        os: 'linux',
        isRoot: true,
        binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
        binaryFound: true,
        capNetRawEffective: true,
        capNetRawBounding: true,
        noNewPrivs: false,
        binaryCapNetRaw: true,
        canStart: true,
        sitModuleLoaded: false,
        firewallHints: [],
        warnings: [],
        errors: [],
      },
      process: {
        name: 'he-ipv6-pool',
        running: false,
        binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
        binaryFound: true,
        pid: 0,
        uptimeSec: 0,
        restarts: 0,
        lastError: '',
      },
      configPath: '/etc/x-ui/sidecars/he-ipv6-pool/config.json',
      syncedTags: [],
      stickyUsername: 'hepool-session-main',
      cidr64Username: 'hepool-cidr-64',
      rotateUsername: 'hepool',
    };

    vi.mocked(HttpUtil.post).mockImplementation((url: string, data?: unknown) => {
      if (url === '/panel/api/xray/he-ipv6/data') {
        return Promise.resolve({ success: true, msg: '', obj: baseState } as never);
      }
      if (url === '/panel/api/xray/he-ipv6/logs') {
        return Promise.resolve({ success: true, msg: '', obj: [] } as never);
      }
      if (url === '/panel/api/xray/he-ipv6/save') {
        savedPayloads.push(data);
        return Promise.resolve({
          success: true,
          msg: '',
          obj: {
            ...baseState,
            settings: {
              ...(data as Record<string, unknown>),
              hasPassword: true,
              has48Prefix: true,
            },
          },
        } as never);
      }
      return Promise.resolve({ success: true, msg: '', obj: null } as never);
    });

    renderWithProviders(<HeIpv6Modal open onClose={vi.fn()} />);

    await screen.findByLabelText('HE Server IPv4');
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^Start$/ })).not.toHaveProperty('disabled', true);
    });

    fireEvent.change(screen.getByLabelText('HE Server IPv4'), {
      target: { value: '216.66.80.30' },
    });
    fireEvent.change(screen.getByLabelText('Routed IPv6 Prefixes'), {
      target: { value: '2001:470:abcd::/48' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(savedPayloads).toHaveLength(1);
    });
    expect(savedPayloads[0]).toEqual({
      enabled: false,
      serverIpv4: '216.66.80.30',
      localIpv4: '',
      prefixes: ['2001:470:abcd::/48'],
      mtu: 1480,
      bindHost: '127.0.0.1',
      port: 10800,
      username: 'hepool',
      password: '',
      sessionId: 'main',
      sessionTtlMins: 0,
    });
  });

  it('submits HeIpv6Modal with manual password and MTU 0', async () => {
    const savedPayloads: unknown[] = [];
    const baseState = {
      settings: {
        enabled: true,
        serverIpv4: '216.66.80.30',
        localIpv4: '',
        prefixes: ['2001:470:abcd::/48'],
        mtu: 1480,
        bindHost: '127.0.0.1',
        port: 10800,
        username: 'hepool',
        hasPassword: false,
        has48Prefix: true,
        sessionId: 'main',
        sessionTtlMins: 0,
      },
      preflight: {
        os: 'linux',
        isRoot: true,
        binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
        binaryFound: true,
        capNetRawEffective: true,
        capNetRawBounding: true,
        noNewPrivs: false,
        binaryCapNetRaw: true,
        canStart: true,
        sitModuleLoaded: false,
        firewallHints: [],
        warnings: [],
        errors: [],
      },
      process: {
        name: 'he-ipv6-pool',
        running: false,
        binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
        binaryFound: true,
        pid: 0,
        uptimeSec: 0,
        restarts: 0,
        lastError: '',
      },
      configPath: '/etc/x-ui/sidecars/he-ipv6-pool/config.json',
      syncedTags: [],
      stickyUsername: 'hepool-session-main',
      cidr64Username: 'hepool-cidr-64',
      rotateUsername: 'hepool',
    };

    vi.mocked(HttpUtil.post).mockImplementation((url: string, data?: unknown) => {
      if (url === '/panel/api/xray/he-ipv6/data') {
        return Promise.resolve({ success: true, msg: '', obj: baseState } as never);
      }
      if (url === '/panel/api/xray/he-ipv6/logs') {
        return Promise.resolve({ success: true, msg: '', obj: [] } as never);
      }
      if (url === '/panel/api/xray/he-ipv6/save') {
        savedPayloads.push(data);
        return Promise.resolve({ success: true, msg: '', obj: baseState } as never);
      }
      return Promise.resolve({ success: true, msg: '', obj: null } as never);
    });

    renderWithProviders(<HeIpv6Modal open onClose={vi.fn()} />);

    await screen.findByLabelText('MTU');
    await waitFor(() => {
      expect((screen.getByLabelText('HE Server IPv4') as HTMLInputElement).value).toBe(
        '216.66.80.30',
      );
    });

    const mtuInput = screen.getByLabelText('MTU');
    fireEvent.change(mtuInput, { target: { value: '0' } });
    fireEvent.blur(mtuInput);
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'ManualSecret99!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(savedPayloads).toHaveLength(1);
    });
    expect(savedPayloads[0]).toMatchObject({
      serverIpv4: '216.66.80.30',
      prefixes: ['2001:470:abcd::/48'],
      mtu: 0,
      password: 'ManualSecret99!',
    });
  });

  it('shows visible validation and API error messages in HeIpv6Modal', async () => {
    let failBackend = false;
    const baseState = {
      settings: {
        enabled: false,
        serverIpv4: '',
        localIpv4: '',
        prefixes: [],
        mtu: 1480,
        bindHost: '127.0.0.1',
        port: 10800,
        username: 'hepool',
        hasPassword: false,
        has48Prefix: false,
        sessionId: 'main',
        sessionTtlMins: 0,
      },
      preflight: {
        os: 'linux',
        isRoot: true,
        binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
        binaryFound: true,
        capNetRawEffective: true,
        capNetRawBounding: true,
        noNewPrivs: false,
        binaryCapNetRaw: true,
        canStart: true,
        sitModuleLoaded: false,
        firewallHints: [],
        warnings: [],
        errors: [],
      },
      process: {
        name: 'he-ipv6-pool',
        running: false,
        binaryPath: '/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64',
        binaryFound: true,
        pid: 0,
        uptimeSec: 0,
        restarts: 0,
        lastError: '',
      },
      configPath: '/etc/x-ui/sidecars/he-ipv6-pool/config.json',
      syncedTags: [],
      stickyUsername: 'hepool-session-main',
      cidr64Username: 'hepool-cidr-64',
      rotateUsername: 'hepool',
    };

    const postMock = vi.mocked(HttpUtil.post).mockImplementation((url: string) => {
      if (url === '/panel/api/xray/he-ipv6/data') {
        return Promise.resolve({ success: true, msg: '', obj: baseState } as never);
      }
      if (url === '/panel/api/xray/he-ipv6/logs') {
        return Promise.resolve({ success: true, msg: '', obj: [] } as never);
      }
      if (url === '/panel/api/xray/he-ipv6/save' && failBackend) {
        return Promise.resolve({
          success: false,
          msg: 'backend rejected he-ipv6 config',
          obj: null,
        } as never);
      }
      return Promise.resolve({ success: true, msg: '', obj: null } as never);
    });

    renderWithProviders(<HeIpv6Modal open onClose={vi.fn()} />);
    await screen.findByLabelText('HE Server IPv4');

    // Empty required fields must display validation error without calling save POST.
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      expect(screen.getAllByText('HE Server IPv4 is required').length).toBeGreaterThan(0);
    });
    expect(postMock).not.toHaveBeenCalledWith(
      '/panel/api/xray/he-ipv6/save',
      expect.anything(),
      expect.anything(),
    );

    // Valid client inputs followed by backend error must render visible error alert.
    failBackend = true;
    fireEvent.change(screen.getByLabelText('HE Server IPv4'), {
      target: { value: '216.66.80.30' },
    });
    fireEvent.change(screen.getByLabelText('Routed IPv6 Prefixes'), {
      target: { value: '2001:470:abcd::/48' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(screen.getByText('backend rejected he-ipv6 config')).toBeTruthy();
    });
  });

  it('submits UsqueModal edited values and surfaces validation and API errors', async () => {
    const savedPayloads: unknown[] = [];
    let failBackend = false;
    const baseState = {
      settings: {
        enabled: false,
        mode: 'socks',
        bindHost: '127.0.0.1',
        port: 10810,
        username: '',
        hasPassword: false,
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
      },
      device: { registered: false },
      process: {
        name: 'usque',
        running: false,
        binaryPath: '/usr/local/x-ui/bin/usque-linux-amd64',
        binaryFound: true,
        pid: 0,
        uptimeSec: 0,
        restarts: 0,
        lastError: '',
      },
      configPath: '/etc/x-ui/sidecars/usque/config.json',
      outboundPresent: false,
    };

    const postMock = vi.mocked(HttpUtil.post).mockImplementation((url: string, data?: unknown) => {
      if (url === '/panel/api/xray/usque/data') {
        return Promise.resolve({ success: true, msg: '', obj: baseState } as never);
      }
      if (url === '/panel/api/xray/usque/logs') {
        return Promise.resolve({ success: true, msg: '', obj: [] } as never);
      }
      if (url === '/panel/api/xray/usque/save') {
        savedPayloads.push(data);
        if (failBackend) {
          return Promise.resolve({
            success: false,
            msg: 'usque disk write error',
            obj: null,
          } as never);
        }
        return Promise.resolve({
          success: true,
          msg: '',
          obj: {
            ...baseState,
            settings: { ...(data as Record<string, unknown>), hasPassword: true },
          },
        } as never);
      }
      return Promise.resolve({ success: true, msg: '', obj: null } as never);
    });

    renderWithProviders(<UsqueModal open onClose={vi.fn()} />);

    const sniInput = await screen.findByLabelText('SNI');
    await waitFor(() => {
      expect((sniInput as HTMLInputElement).value).toBe('zt-masque.cloudflareclient.com');
    });

    // Username without password when none stored must fail validation visibly without POSTing.
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'proxyuser' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      expect(
        screen.getAllByText('Password is required when proxy username is configured').length,
      ).toBeGreaterThan(0);
    });
    expect(postMock).not.toHaveBeenCalledWith(
      '/panel/api/xray/usque/save',
      expect.anything(),
      expect.anything(),
    );

    // Fill edited fields and submit; verify full edited payload is sent.
    fireEvent.change(sniInput, { target: { value: 'edge-masque.cloudflareclient.com' } });
    fireEvent.change(screen.getByLabelText('Endpoint IPv4'), {
      target: { value: '162.159.198.2' },
    });
    fireEvent.change(screen.getByLabelText('SOCKS5 Port'), { target: { value: '10812' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'StrongPass99!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(savedPayloads).toHaveLength(1);
    });
    expect(savedPayloads[0]).toEqual({
      enabled: false,
      mode: 'socks',
      bindHost: '127.0.0.1',
      port: 10812,
      username: 'proxyuser',
      password: 'StrongPass99!',
      clearPassword: false,
      sni: 'edge-masque.cloudflareclient.com',
      connectPort: 443,
      endpointV4: '162.159.198.2',
      endpointV6: '',
      useIPv6: false,
      useHTTP2: false,
      alwaysReconnect: true,
      noTunnelIPv4: false,
      noTunnelIPv6: false,
      outboundTag: 'usque-zt',
    });

    // Backend failure renders visible alert inside modal.
    failBackend = true;
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      expect(screen.getByText('usque disk write error')).toBeTruthy();
    });
  });

  it('clears unsaved JWT input when UsqueModal closes and sets autoComplete=new-password', async () => {
    const baseState = {
      settings: {
        enabled: false,
        mode: 'socks',
        bindHost: '127.0.0.1',
        port: 10810,
        username: '',
        hasPassword: false,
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
      },
      device: { registered: false },
      process: {
        name: 'usque',
        running: false,
        binaryPath: '/usr/local/x-ui/bin/usque-linux-amd64',
        binaryFound: true,
        pid: 0,
        uptimeSec: 0,
        restarts: 0,
        lastError: '',
      },
      configPath: '/etc/x-ui/sidecars/usque/config.json',
      outboundPresent: false,
    };

    vi.mocked(HttpUtil.post).mockImplementation((url: string) => {
      if (url === '/panel/api/xray/usque/data') {
        return Promise.resolve({ success: true, msg: '', obj: baseState } as never);
      }
      return Promise.resolve({ success: true, msg: '', obj: [] } as never);
    });

    const onClose = vi.fn();
    renderWithProviders(<UsqueModal open onClose={onClose} />);

    const header = await screen.findByText('Device Registration & Enrollment');
    fireEvent.click(header);

    const jwtField = (await screen.findByLabelText(
      'Optional Zero Trust Team JWT (leave empty for free WARP registration)',
    )) as HTMLInputElement;
    expect(jwtField.getAttribute('autocomplete')).toBe('new-password');

    fireEvent.change(jwtField, { target: { value: 'eyJhbGciOi.unsaved.jwt' } });
    expect(jwtField.value).toBe('eyJhbGciOi.unsaved.jwt');

    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalledOnce();
    expect(jwtField.value).toBe('');
  });
});
