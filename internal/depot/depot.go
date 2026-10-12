// Package depot is a read-only file locker under a root directory.
package depot

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxList = 10_000

// Entry is one path in a depot listing.
type Entry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Dir  bool   `json:"dir,omitempty"`
}

// SafeJoin resolves rel under root. Empty rel is the root itself.
func SafeJoin(root, rel string) (string, error) {
	root = filepath.Clean(root)
	rel = strings.TrimSpace(rel)
	rel = strings.ReplaceAll(rel, "\\", "/")
	if rel == "" || rel == "." {
		return root, nil
	}
	if strings.Contains(rel, "..") || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("depot: invalid path")
	}
	if len(rel) >= 2 && rel[1] == ':' {
		return "", fmt.Errorf("depot: invalid path")
	}
	dest := filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))
	relToRoot, err := filepath.Rel(root, dest)
	if err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("depot: invalid path")
	}
	return dest, nil
}

// List walks rel (or root) and returns relative entries. Non-recursive for a
// file request; recursive listing of the tree for empty/"." .
func List(root, rel string) ([]Entry, error) {
	base, err := SafeJoin(root, rel)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("depot: %w", err)
	}
	if !st.IsDir() {
		p := strings.TrimPrefix(filepath.ToSlash(rel), "/")
		if p == "" {
			p = filepath.Base(base)
		}
		return []Entry{{Path: p, Size: st.Size()}}, nil
	}
	var out []Entry
	err = filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if p == base {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		relP, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		relP = filepath.ToSlash(relP)
		out = append(out, Entry{Path: relP, Size: info.Size(), Dir: info.IsDir()})
		if len(out) >= maxList {
			return fmt.Errorf("depot: listing exceeds %d entries", maxList)
		}
		return nil
	})
	return out, err
}

// ResolveFile returns an absolute path to a regular file under root.
// Intermediate symlink directories and a final symlink are refused (M-18, L-4).
func ResolveFile(root, rel string) (string, error) {
	p, err := SafeJoin(root, rel)
	if err != nil {
		return "", err
	}
	root = filepath.Clean(root)
	if p == root {
		return "", fmt.Errorf("depot: path is a directory; use --list")
	}
	if err := refuseSymlinkComponents(root, p); err != nil {
		return "", err
	}
	st, err := os.Lstat(p)
	if err != nil {
		return "", fmt.Errorf("depot: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 || st.IsDir() || !st.Mode().IsRegular() {
		return "", fmt.Errorf("depot: not a regular file")
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("depot: %w", err)
	}
	relToRoot, err := filepath.Rel(root, resolved)
	if err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("depot: invalid path")
	}
	return resolved, nil
}

// refuseSymlinkComponents Lstats every path component from root to dest and
// rejects any symlink (directory or file).
func refuseSymlinkComponents(root, dest string) error {
	rel, err := filepath.Rel(root, dest)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("depot: invalid path")
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("depot: %w", err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("depot: not a regular file")
		}
	}
	return nil
}
