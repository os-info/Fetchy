package diag

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogger_Levels(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, LevelVerbose)

	l.Info("info message")
	l.Verbose("verbose message")
	l.Debug("debug message") // should NOT appear at verbose level

	output := buf.String()
	if !strings.Contains(output, "info message") {
		t.Error("missing info message")
	}
	if !strings.Contains(output, "verbose message") {
		t.Error("missing verbose message")
	}
	if strings.Contains(output, "debug message") {
		t.Error("debug message should not appear at verbose level")
	}
}

func TestLogger_DebugLevel(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, LevelDebug)

	l.Info("info")
	l.Verbose("verbose")
	l.Debug("debug")

	output := buf.String()
	if !strings.Contains(output, "debug") {
		t.Error("debug message should appear at debug level")
	}
}

func TestLogger_NormalLevel(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, LevelNormal)

	l.Info("info")
	l.Verbose("verbose")
	l.Error("error")

	output := buf.String()
	if !strings.Contains(output, "info") {
		t.Error("info missing")
	}
	if strings.Contains(output, "verbose") {
		t.Error("verbose should not appear at normal level")
	}
	if !strings.Contains(output, "error") {
		t.Error("error missing")
	}
}
