package sidecar

import (
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

const (
	defaultMaxLogLines = 200
	maxLogLineBytes    = 512
)

// LogBuffer captures process stdout/stderr into a secret-redacted ring buffer.
type LogBuffer struct {
	mu       sync.Mutex
	name     string
	maxLines int
	secrets  []string
	buf      string
	lines    []string
	lastLine string
}

// NewLogBuffer creates a ring-buffered log writer for the named sidecar.
func NewLogBuffer(name string, maxLines int) *LogBuffer {
	if maxLines <= 0 {
		maxLines = defaultMaxLogLines
	}
	return &LogBuffer{
		name:     name,
		maxLines: maxLines,
	}
}

// SetSecrets updates literal secret values to scrub before buffering or logging.
func (w *LogBuffer) SetSecrets(secrets ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	cleaned := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			cleaned = append(cleaned, s)
		}
	}
	w.secrets = cleaned
}

// Write consumes process output bytes and emits sanitized complete lines.
func (w *LogBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf += string(p)
	for {
		idx := strings.IndexByte(w.buf, '\n')
		if idx < 0 {
			break
		}
		line := w.buf[:idx]
		w.buf = w.buf[idx+1:]
		w.emitLocked(line)
	}
	if len(w.buf) > maxLogLineBytes*4 {
		line := w.buf
		w.buf = ""
		w.emitLocked(line)
	}
	return len(p), nil
}

// Flush emits any trailing unterminated line on process exit.
func (w *LogBuffer) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf != "" {
		line := w.buf
		w.buf = ""
		w.emitLocked(line)
	}
}

func (w *LogBuffer) emitLocked(raw string) {
	trimmed := strings.TrimSpace(strings.TrimRight(raw, "\r"))
	if trimmed == "" {
		return
	}
	sanitized := RedactSecrets(trimmed, w.secrets)
	if len(sanitized) > maxLogLineBytes {
		sanitized = sanitized[:maxLogLineBytes] + "..."
	}
	w.lastLine = sanitized
	if len(w.lines) >= w.maxLines {
		copy(w.lines, w.lines[1:])
		w.lines[len(w.lines)-1] = sanitized
	} else {
		w.lines = append(w.lines, sanitized)
	}
	logger.Infof("sidecar[%s]: %s", w.name, sanitized)
}

// LastLine returns the most recent sanitized output line.
func (w *LogBuffer) LastLine() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastLine
}

// Lines returns up to limit most recent sanitized lines (oldest to newest).
func (w *LogBuffer) Lines(limit int) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if limit <= 0 || limit > len(w.lines) {
		limit = len(w.lines)
	}
	start := len(w.lines) - limit
	out := make([]string, limit)
	copy(out, w.lines[start:])
	return out
}
