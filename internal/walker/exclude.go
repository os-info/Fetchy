// Package walker provides recursive directory walking with manifest building.
package walker

import (
	"path/filepath"
	"strings"
)

// Default exclude patterns for common files that should typically be skipped.
var DefaultExcludes = []string{
	".git",
	".svn",
	".hg",
	".DS_Store",
	"Thumbs.db",
	"*.swp",
	"*.swo",
	"*~",
}

// Matcher handles glob pattern matching for exclusions.
type Matcher struct {
	patterns []string
}

// NewMatcher creates a new Matcher with the given patterns.
func NewMatcher(patterns []string) *Matcher {
	return &Matcher{
		patterns: patterns,
	}
}

// Match returns true if the path matches any exclude pattern.
// Supports:
// - Simple globs: *.tmp, *.log
// - Directory patterns: .git, node_modules
// - Path patterns: **/test/*, build/*
func (m *Matcher) Match(path string) bool {
	if len(m.patterns) == 0 {
		return false
	}

	// Get the base name for simple pattern matching
	base := filepath.Base(path)

	for _, pattern := range m.patterns {
		// Handle ** prefix for recursive matching
		if strings.HasPrefix(pattern, "**/") {
			// Match against the suffix anywhere in the path
			suffix := pattern[3:]
			if matchPathSuffix(path, suffix) {
				return true
			}
			continue
		}

		// Try matching against the full path
		if matched, _ := filepath.Match(pattern, path); matched {
			return true
		}

		// Try matching against just the base name
		if matched, _ := filepath.Match(pattern, base); matched {
			return true
		}

		// Handle directory patterns (exact match on any path component)
		if !strings.Contains(pattern, "*") && !strings.Contains(pattern, "?") {
			// Check if pattern matches any component of the path
			parts := strings.Split(filepath.ToSlash(path), "/")
			for _, part := range parts {
				if part == pattern {
					return true
				}
			}
		}
	}

	return false
}

// matchPathSuffix checks if path ends with the given suffix pattern.
func matchPathSuffix(path, suffix string) bool {
	// Convert to slash for consistent matching
	pathSlash := filepath.ToSlash(path)

	// Try to match suffix at various points in the path
	parts := strings.Split(pathSlash, "/")
	for i := range parts {
		subpath := strings.Join(parts[i:], "/")
		if matched, _ := filepath.Match(suffix, subpath); matched {
			return true
		}
		// Also try matching just from this component
		if matched, _ := filepath.Match(suffix, parts[i]); matched {
			return true
		}
	}

	return false
}
