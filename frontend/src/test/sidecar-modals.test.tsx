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
});
