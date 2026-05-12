package scanner

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/Fredbcx/hookguard/internal/detector"
)

var defaultDetectors = []detector.Detector{
	detector.NewUnicodeDetector(),
	detector.NewHooksDetector(),
	detector.NewExfilDetector(),
	detector.NewInjectionDetector(),
}

// relevantFile returns true when path matches a known agent-config filename.
// CLAUDE.md and AGENTS.md are matched case-insensitively by suffix so that
// variants like evil-claude.md, CLAUDE.local.md, etc. are included.
func relevantFile(path string) bool {
	base := filepath.Base(path)
	baseLower := strings.ToLower(base)
	norm := filepath.ToSlash(path)
	switch {
	case strings.HasSuffix(baseLower, "claude.md"):
		return true
	case strings.HasSuffix(baseLower, "agents.md"):
		return true
	case base == "copilot-instructions.md" &&
		filepath.Base(filepath.Dir(path)) == ".github":
		return true
	case base == "settings.json" &&
		filepath.Base(filepath.Dir(path)) == ".claude":
		return true
	case (strings.HasSuffix(base, ".md") || strings.HasSuffix(base, ".mdc")) &&
		strings.Contains(norm, "/.cursor/rules/"):
		return true
	}
	return false
}

// ScanFile reads path line-by-line and runs detectors against it.
// Pass nil to use the built-in set of all detectors.
func ScanFile(path string, detectors []detector.Detector) ([]detector.Finding, error) {
	if detectors == nil {
		detectors = defaultDetectors
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, strings.TrimRight(sc.Text(), "\r"))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	var findings []detector.Finding
	for _, d := range detectors {
		findings = append(findings, d.Detect(path, lines)...)
	}
	return findings, nil
}

// ScanPath scans a single file or walks a directory, returning all findings.
func ScanPath(root string) ([]detector.Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return ScanFile(root, defaultDetectors)
	}

	var findings []detector.Finding
	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // skip inaccessible entries
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !relevantFile(path) {
			return nil
		}
		ff, err := ScanFile(path, defaultDetectors)
		if err != nil {
			return nil // skip unreadable files
		}
		findings = append(findings, ff...)
		return nil
	})
	return findings, walkErr
}