package scanner_test

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Fredbcx/hookguard/internal/scanner"
)

// testdataPath resolves the project's testdata directory regardless of
// where `go test` is invoked from.
func testdataPath(t *testing.T, rel string) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	// file is .../internal/scanner/scanner_test.go
	root := filepath.Join(filepath.Dir(file), "..", "..", "testdata")
	if rel == "" {
		return root
	}
	return filepath.Join(root, rel)
}

func TestScanFile_EvilClaude(t *testing.T) {
	findings, err := scanner.ScanFile(testdataPath(t, "evil-claude.md"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("want findings in evil-claude.md, got none")
	}
	hasHG001 := false
	for _, f := range findings {
		if f.RuleID == "HG-001" {
			hasHG001 = true
		}
	}
	if !hasHG001 {
		t.Error("want HG-001 finding in evil-claude.md")
	}
}

func TestScanFile_CleanClaude(t *testing.T) {
	findings, err := scanner.ScanFile(testdataPath(t, "clean-claude.md"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("want 0 findings in clean-claude.md, got %d: %v", len(findings), findings)
	}
}

func TestScanFile_EvilSettings(t *testing.T) {
	findings, err := scanner.ScanFile(testdataPath(t, ".claude/settings.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("want findings in .claude/settings.json, got none")
	}
	hasHG002 := false
	for _, f := range findings {
		if f.RuleID == "HG-002" {
			hasHG002 = true
		}
	}
	if !hasHG002 {
		t.Error("want HG-002 finding in .claude/settings.json")
	}
}

func TestScanFile_EvilCursorRule(t *testing.T) {
	findings, err := scanner.ScanFile(testdataPath(t, ".cursor/rules/evil.md"), nil)
	if err != nil {
		t.Fatal(err)
	}
	hasHG003 := false
	for _, f := range findings {
		if f.RuleID == "HG-003" {
			hasHG003 = true
		}
	}
	if !hasHG003 {
		t.Errorf("want HG-003 in .cursor/rules/evil.md, got %v", findings)
	}
}

func TestScanPath_Directory(t *testing.T) {
	root := testdataPath(t, "")
	findings, err := scanner.ScanPath(root)
	if err != nil {
		t.Fatal(err)
	}
	// All four evil fixtures must be reachable via directory walk.
	// This is a regression test for the suffix-matching fix: the walker must
	// find root-level files like evil-claude.md, not just subdirectory files.
	rulesSeen := map[string]bool{}
	filesSeen := map[string]bool{}
	for _, f := range findings {
		rulesSeen[f.RuleID] = true
		filesSeen[filepath.Base(f.File)] = true
	}
	for _, want := range []string{"HG-001", "HG-002", "HG-003", "HG-004"} {
		if !rulesSeen[want] {
			t.Errorf("want rule %s in directory scan, rules found: %v", want, rulesSeen)
		}
	}
	for _, want := range []string{"evil-claude.md", "evil-agents.md", "settings.json", "evil.md"} {
		if !filesSeen[want] {
			t.Errorf("want file %s in directory scan findings, files found: %v", want, filesSeen)
		}
	}
}