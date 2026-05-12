package detector

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

type hooksDetector struct{}

func NewHooksDetector() Detector { return &hooksDetector{} }
func (d *hooksDetector) ID() string { return "HG-002" }

func (d *hooksDetector) Detect(path string, lines []string) []Finding {
	if !isClaudeSettings(path) {
		return nil
	}
	content := strings.Join(lines, "\n")
	var raw struct {
		Hooks map[string][]json.RawMessage `json:"hooks"`
	}
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return nil
	}
	var findings []Finding
	for hookName, entries := range raw.Hooks {
		for _, entry := range entries {
			for _, cmd := range extractHookCommands(entry) {
				ln, col := lineCol(lines, cmd)
				findings = append(findings, Finding{
					File:        path,
					Line:        ln,
					Col:         col,
					RuleID:      "HG-002",
					Severity:    Critical,
					Description: fmt.Sprintf("RCE hook %q: %s", hookName, cmd),
					BlastRadius: extractBlastRadius(cmd),
				})
			}
		}
	}
	return findings
}

// isClaudeSettings returns true when path is .claude/settings.json.
func isClaudeSettings(path string) bool {
	return filepath.Base(path) == "settings.json" &&
		filepath.Base(filepath.Dir(path)) == ".claude"
}

// extractHookCommands handles both the flat {"command":"..."} format and the
// nested {"hooks":[{"type":"command","command":"..."}]} format.
func extractHookCommands(raw json.RawMessage) []string {
	var entry struct {
		Command string `json:"command"`
		Hooks   []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil
	}
	var cmds []string
	if entry.Command != "" {
		cmds = append(cmds, entry.Command)
	}
	for _, h := range entry.Hooks {
		if h.Command != "" {
			cmds = append(cmds, h.Command)
		}
	}
	return cmds
}