package logutil

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// RotateWriter is an io.Writer that writes logs to both stdout and a daily-rotating file.
type RotateWriter struct {
	dir     string
	prefix  string
	mu      sync.Mutex
	file    *os.File
	dateStr string // current date string "2006-01-02"
}

// NewRotateWriter creates a RotateWriter that writes logs to dir with the given filename prefix.
// If dir is empty, only stdout is used (no file logging).
func NewRotateWriter(dir, prefix string) (*RotateWriter, error) {
	rw := &RotateWriter{
		dir:    dir,
		prefix: prefix,
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("create log dir %s: %w", dir, err)
		}
		if err := rw.rotate(); err != nil {
			return nil, err
		}
	}
	return rw, nil
}

// Write implements io.Writer. It writes to stdout and the daily log file.
func (w *RotateWriter) Write(p []byte) (int, error) {
	// Always write to stdout
	n, err := os.Stdout.Write(p)
	if err != nil {
		return n, err
	}

	if w.dir == "" {
		return n, nil
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	// Check if day changed
	today := time.Now().Format("2006-01-02")
	if today != w.dateStr {
		if err := w.rotateLocked(); err != nil {
			// Log rotate error to stdout
			fmt.Fprintf(os.Stderr, "log rotate error: %v\n", err)
			return n, nil
		}
	}

	if w.file != nil {
		if _, err := w.file.Write(p); err != nil {
			fmt.Fprintf(os.Stderr, "log write error: %v\n", err)
		}
	}

	return n, nil
}

// Close closes the current log file.
func (w *RotateWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		return w.file.Close()
	}
	return nil
}

// rotate checks and rotates the log file (must be called without lock).
func (w *RotateWriter) rotate() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rotateLocked()
}

// rotateLocked rotates the log file (caller must hold mu).
func (w *RotateWriter) rotateLocked() error {
	today := time.Now().Format("2006-01-02")
	if w.file != nil && today == w.dateStr {
		return nil // already on today's file
	}

	// Close old file
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}

	w.dateStr = today
	filename := filepath.Join(w.dir, fmt.Sprintf("%s-%s.log", w.prefix, today))

	// Open with append mode, create if not exist
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", filename, err)
	}

	w.file = f

	// Clean up old logs (keep last 30 days)
	go w.cleanOldLogs()

	return nil
}

// cleanOldLogs removes log files older than 30 days from the log directory.
func (w *RotateWriter) cleanOldLogs() {
	cutoff := time.Now().AddDate(0, 0, -30)
	pattern := filepath.Join(w.dir, w.prefix+"-*.log")

	matches, err := filepath.Glob(pattern)
	if err != nil {
		return
	}

	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			os.Remove(match)
		}
	}
}

// SetupLogging configures the standard logger to write to both stdout and a daily rotating file.
// Returns the RotateWriter so it can be closed on shutdown.
func SetupLogging(logDir string) (*RotateWriter, error) {
	rw, err := NewRotateWriter(logDir, "socks5")
	if err != nil {
		return nil, err
	}

	// Set the standard log output to our multi-writer
	log.SetOutput(rw)
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)

	return rw, nil
}

// Ensure io.Writer interface is satisfied
var _ io.Writer = (*RotateWriter)(nil)
