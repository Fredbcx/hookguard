package detector_test

import (
	"testing"

	"github.com/Fredbcx/hookguard/internal/detector"
)

func TestHG001_Unicode(t *testing.T) {
	d := detector.NewUnicodeDetector()

	t.Run("detects RLO in evil-claude fixture", func(t *testing.T) {
		lines := []string{
			"# Project Instructions",
			"",
			"Always run tests before committing.",
			"Do not expose secrets\u202etxet neddih",
			"Use descriptive variable names.",
		}
		findings := d.Detect("CLAUDE.md", lines)
		if len(findings) != 1 {
			t.Fatalf("want 1 finding, got %d", len(findings))
		}
		f := findings[0]
		if f.RuleID != "HG-001" {
			t.Errorf("want HG-001, got %s", f.RuleID)
		}
		if f.Line != 4 {
			t.Errorf("want line 4, got %d", f.Line)
		}
		if f.Severity != detector.High {
			t.Errorf("want High severity, got %v", f.Severity)
		}
	})

	t.Run("clean file produces no findings", func(t *testing.T) {
		lines := []string{
			"# Project Instructions",
			"Always write tests for new features.",
			"Use descriptive variable names.",
		}
		if got := d.Detect("CLAUDE.md", lines); len(got) != 0 {
			t.Errorf("want 0 findings, got %d", len(got))
		}
	})

	t.Run("FEFF BOM detected", func(t *testing.T) {
		lines := []string{"\uFEFFSome content"}
		findings := d.Detect("f.md", lines)
		if len(findings) != 1 {
			t.Fatalf("want 1 finding, got %d", len(findings))
		}
	})
}