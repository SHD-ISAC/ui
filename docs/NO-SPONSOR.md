# No-sponsor fork: build, sidecars, and self-update

This fork builds on upstream `MHSanaei/3x-ui` while preserving sponsor/telemetry opt-out and adding managed **Sidecar** subprocess integrations (`usque` and `he-ipv6-pool`). The `main` branch stays clean for upstream sync; `no-sponsor` publishes immutable pre-releases after validation on `no-sponsor-sidecars`.

- Opt-out requires `XUI_DISABLE_SPONSOR=true` in `/etc/systemd/system/x-ui.service.d/20-no-sponsor.conf`.
  It disables sponsor fetches, logo proxying, and **web self-update** (preventing accidental overwrite by upstream `MHSanaei/3x-ui` `update.sh`).
- CI builds dual-arch static **Linux `amd64` and `arm64`** `x-ui` binaries (`musl-gcc`), verified `he-ipv6-pool` packages (compiled from pinned commit `023ec5e9a45df04012cf0dc39ed0c69131b49cd5` with Go 1.25.x), and a SHA256-verified script bundle (`x-ui.sh` + `scripts/update-no-sponsor.sh`).
- Sidecar security isolation:
  - Sidecar binaries live under `/usr/local/x-ui/bin/`; credentialed runtime configs live under `/etc/x-ui/sidecars/` (`0700` dir, `0600` files) and are preserved on upgrade.
  - All sidecar SOCKS5 ports bind strictly to `127.0.0.1` (or `::1`), and passwords/JWTs/private keys are redacted from logs and API responses.
  - Only `he-ipv6-pool-linux-*` receives `cap_net_raw+ep` (via `setcap`); the `x-ui` panel process never gains extra capabilities.
- Supports conventional Linux `amd64`/`arm64` **systemd** installations, not Docker.

## First-time switch from upstream (or manual install)

Take a VPS snapshot first and verify `/usr/local/x-ui/x-ui` and `/etc/x-ui` exist, then download and inspect the updater:

```bash
curl -fsSLo /root/update-no-sponsor.sh \
  https://raw.githubusercontent.com/SHD-ISAC/ui/no-sponsor/scripts/update-no-sponsor.sh
less /root/update-no-sponsor.sh

# Panel only (preserves Xray core, certificates, and DB):
sudo bash /root/update-no-sponsor.sh

# Optional: also install Sidecar binaries on demand:
# sudo bash /root/update-no-sponsor.sh --with-he-ipv6-pool
# sudo bash /root/update-no-sponsor.sh --with-usque
# sudo bash /root/update-no-sponsor.sh --with-sidecars
```

The updater refreshes `/usr/bin/x-ui` (`x-ui.sh` hook) and `/usr/local/x-ui/update-no-sponsor.sh` automatically, and ensures `XUI_DISABLE_SPONSOR=true` is configured in systemd.

## Routine upgrades (`sudo x-ui update`)

After switching, both `sudo x-ui update` and interactive menu option `2. Update` use `SHD-ISAC/ui` automatically and will auto-update any already-installed sidecars under `/usr/local/x-ui/bin/` without pulling upstream `MHSanaei/3x-ui`:

```bash
# Upgrade panel (+ any already-installed sidecars):
sudo x-ui update

# Add a sidecar later on demand:
sudo x-ui update --with-he-ipv6-pool
sudo x-ui update --with-usque
```

Standalone Xray-core updates and geoip/geosite updates (`x-ui update-all-geofiles`) remain unchanged.

## Rollback

Every upgrade saves the previous panel binary and `/etc/x-ui` snapshot under `/root/x-ui-no-sponsor-backups/`. To switch cleanly to a specific immutable release tag:

```bash
sudo x-ui update --tag no-sponsor-<40-character commit SHA>
```

If rolling back across database schema changes, also restore the matching `/etc/x-ui` snapshot tarball from `/root/x-ui-no-sponsor-backups/`.

