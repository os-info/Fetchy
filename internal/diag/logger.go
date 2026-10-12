// internal/diag/logger.go
package diag

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// LogLevel controls verbosity
type LogLevel int

const (
	LevelNormal  LogLevel = 0 // Progress, errors, summary
	LevelVerbose LogLevel = 1 // + connection details, chunk progress, retries
	LevelDebug   LogLevel = 2 // + syscall details, TLS handshake, timing
)

// Logger provides structured logging with configurable verbosity
type Logger struct {
	writer io.Writer
	level  LogLevel
	mu     sync.Mutex
}

// NewLogger creates a logger writing to the given writer
func NewLogger(w io.Writer, level LogLevel) *Logger {
	return &Logger{writer: w, level: level}
}

func (l *Logger) log(level LogLevel, tag, format string, args ...interface{}) {
	if level > l.level {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	timestamp := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(l.writer, "%s [%s] %s\n", timestamp, tag, msg)
}

// Info logs at normal level
func (l *Logger) Info(format string, args ...interface{}) {
	l.log(LevelNormal, "INFO", format, args...)
}

// Error logs at normal level with ERROR tag
func (l *Logger) Error(format string, args ...interface{}) {
	l.log(LevelNormal, "ERROR", format, args...)
}

// Verbose logs at verbose level
func (l *Logger) Verbose(format string, args ...interface{}) {
	l.log(LevelVerbose, "DETAIL", format, args...)
}

// Debug logs at debug level
func (l *Logger) Debug(format string, args ...interface{}) {
	l.log(LevelDebug, "DEBUG", format, args...)
}
