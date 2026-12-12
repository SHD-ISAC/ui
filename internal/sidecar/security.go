package sidecar

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
)

var (
	jwtPattern       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}`)
	jsonSecretRegexp = regexp.MustCompile(`(?i)("(?:password|pass|access_token|private_key|secret|jwt|token)"\s*:\s*")([^"]*)(")`)
	flagSecretNames  = map[string]bool{
		"-w":         true,
		"--password": true,
		"-j":         true,
		"--jwt":      true,
		"--token":    true,
		"--secret":   true,
	}
)

// SidecarConfigRoot returns the private directory outside bin/ where sidecar secrets live.
func SidecarConfigRoot() string {
	return filepath.Join(config.GetDBFolderPath(), "sidecars")
}

// SidecarConfigDir validates a sidecar name and returns its private config directory.
func SidecarConfigDir(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" || strings.ContainsAny(clean, `/\..`) {
		return "", fmt.Errorf("invalid sidecar name: %q", name)
	}
	return filepath.Join(SidecarConfigRoot(), clean), nil
}

// EnsurePrivateDir creates dir if missing and enforces 0700 permissions.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		return os.Chmod(dir, 0o700)
	}
	return nil
}

// WritePrivateFile atomically writes data to path with 0600 permissions inside a 0700 directory.
func WritePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := EnsurePrivateDir(dir); err != nil {
		return fmt.Errorf("ensure private dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp file: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename private file: %w", err)
	}
	cleanup = false
	if runtime.GOOS != "windows" {
		return os.Chmod(path, 0o600)
	}
	return nil
}

// NormalizeLoopbackHost ensures host resolves literally to a loopback IP literal (default 127.0.0.1).
func NormalizeLoopbackHost(host string) (string, error) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return "127.0.0.1", nil
	}
	trimmed = strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.IsLoopback() {
		return "", fmt.Errorf("bind address %q is forbidden; must be loopback (127.0.0.1 or ::1)", host)
	}
	return addr.String(), nil
}

// ValidateLoopbackBind verifies host is loopback and port is in 1..65535.
func ValidateLoopbackBind(host string, port int) (string, string, error) {
	norm, err := NormalizeLoopbackHost(host)
	if err != nil {
		return "", "", err
	}
	if port < 1 || port > 65535 {
		return "", "", fmt.Errorf("port %d must be between 1 and 65535", port)
	}
	return norm, net.JoinHostPort(norm, fmt.Sprintf("%d", port)), nil
}

// BinaryCandidates returns candidate executable paths inside config.GetBinFolderPath().
func BinaryCandidates(baseName string) []string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	binDir := config.GetBinFolderPath()
	return []string{
		filepath.Join(binDir, fmt.Sprintf("%s-%s-%s%s", baseName, runtime.GOOS, runtime.GOARCH, ext)),
		filepath.Join(binDir, baseName+ext),
	}
}

// ResolveBinaryPath finds an installed sidecar executable under config.GetBinFolderPath().
func ResolveBinaryPath(baseName string) (string, error) {
	candidates := BinaryCandidates(baseName)
	for _, path := range candidates {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
			return path, fmt.Errorf("sidecar binary %s is not executable (mode %04o)", path, info.Mode().Perm())
		}
		return path, nil
	}
	return candidates[0], fmt.Errorf("sidecar binary %q not found in %s", baseName, config.GetBinFolderPath())
}

// RedactSecrets masks registered secrets and well-known credential formats from log/error text.
func RedactSecrets(s string, secrets []string) string {
	out := s
	for _, secret := range secrets {
		if len(secret) > 0 {
			out = strings.ReplaceAll(out, secret, "[REDACTED]")
		}
	}
	out = jwtPattern.ReplaceAllString(out, "[REDACTED_JWT]")
	out = jsonSecretRegexp.ReplaceAllString(out, "${1}[REDACTED]${3}")
	return out
}

// RedactArgs returns a copy of args with values of credential flags replaced by [REDACTED].
func RedactArgs(args []string, secrets []string) []string {
	out := make([]string, len(args))
	maskNext := false
	for i, arg := range args {
		if maskNext {
			out[i] = "[REDACTED]"
			maskNext = false
			continue
		}
		lower := strings.ToLower(arg)
		if flagSecretNames[lower] {
			out[i] = arg
			maskNext = true
			continue
		}
		if eq := strings.IndexByte(arg, '='); eq > 0 && flagSecretNames[strings.ToLower(arg[:eq])] {
			out[i] = arg[:eq+1] + "[REDACTED]"
			continue
		}
		out[i] = RedactSecrets(arg, secrets)
	}
	return out
}

// GeneratePassword returns a URL-safe random secret of n bytes (~4*n/3 chars).
func GeneratePassword(numBytes int) (string, error) {
	if numBytes < 12 {
		return "", errors.New("password byte length must be at least 12")
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	raw := make([]byte, numBytes*2)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(numBytes)
	for i := 0; b.Len() < numBytes && i < len(raw); i++ {
		b.WriteByte(alphabet[int(raw[i])%len(alphabet)])
	}
	return b.String(), nil
}

// FingerprintStrings hashes binary, args, and optional config payload to detect config drift.
func FingerprintStrings(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
