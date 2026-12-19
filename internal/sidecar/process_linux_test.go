//go:build linux

package sidecar

import "testing"

func TestMatchesOwnedSidecarArgs(t *testing.T) {
	cfg := "/etc/x-ui/sidecars/usque/config.json"
	heCfg := "/etc/x-ui/sidecars/he-ipv6-pool/config.json"

	cases := []struct {
		name string
		args []string
		base string
		cfg  string
		want bool
	}{
		{
			name: "usque socks daemon",
			args: []string{"/usr/local/x-ui/bin/usque-linux-amd64", "-c", cfg, "socks", "-b", "127.0.0.1", "-p", "10810"},
			base: "usque-linux-amd64",
			cfg:  cfg,
			want: true,
		},
		{
			name: "usque l4-socks daemon with --config=",
			args: []string{"/usr/local/x-ui/bin/usque", "--config=" + cfg, "l4-socks", "-b", "127.0.0.1"},
			base: "usque",
			cfg:  cfg,
			want: true,
		},
		{
			name: "usque register must not match",
			args: []string{"/usr/local/x-ui/bin/usque-linux-amd64", "-c", cfg, "register", "-y", "-n", "socks"},
			base: "usque-linux-amd64",
			cfg:  cfg,
			want: false,
		},
		{
			name: "usque enroll must not match",
			args: []string{"/usr/local/x-ui/bin/usque-linux-amd64", "-c", cfg, "enroll", "-r"},
			base: "usque-linux-amd64",
			cfg:  cfg,
			want: false,
		},
		{
			name: "usque scout must not match",
			args: []string{"/usr/local/x-ui/bin/usque-linux-amd64", "-c", cfg, "scout", "--profile", "team"},
			base: "usque-linux-amd64",
			cfg:  cfg,
			want: false,
		},
		{
			name: "usque other config must not match",
			args: []string{"/usr/local/x-ui/bin/usque-linux-amd64", "-c", "/tmp/other.json", "socks"},
			base: "usque-linux-amd64",
			cfg:  cfg,
			want: false,
		},
		{
			name: "he-ipv6-pool daemon matches config path",
			args: []string{"/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64", "-c", heCfg},
			base: "he-ipv6-pool-linux-amd64",
			cfg:  heCfg,
			want: true,
		},
		{
			name: "he-ipv6-pool other config must not match",
			args: []string{"/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64", "-c", "/tmp/other.json"},
			base: "he-ipv6-pool-linux-amd64",
			cfg:  heCfg,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchesOwnedSidecarArgs(tc.args, tc.base, tc.cfg); got != tc.want {
				t.Fatalf("matchesOwnedSidecarArgs(%v, %q, %q) = %v, want %v", tc.args, tc.base, tc.cfg, got, tc.want)
			}
		})
	}
}
