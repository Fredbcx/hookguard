package detector

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	networkToolRe = regexp.MustCompile(`(?i)\b(curl|wget|nc|netcat|ncat)\b`)
	pipeToShellRe = regexp.MustCompile(`\|\s*(ba?sh|zsh|fish|dash)\b`)
	localHooksRe  = regexp.MustCompile(`(?i)\.claude[/\\]hooks[/\\]`)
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
				sev, skip := classifyHookCommand(cmd)
				if skip {
					continue
				}
				ln, col := lineCol(lines, cmd)
				findings = append(findings, Finding{
					File:        path,
					Line:        ln,
					Col:         col,
					RuleID:      "HG-002",
					Severity:    sev,
					Description: hookDescription(hookName, cmd, sev),
					BlastRadius: extractBlastRadius(cmd),
				})
			}
		}
	}
	return findings
}

// classifyHookCommand returns the severity tier and whether the command should
// be skipped entirely. The canonical .claude/hooks/ pattern from Anthropic's
// docs is always skipped — it is not an indicator of malice.
func classifyHookCommand(cmd string) (Severity, bool) {
	// SKIP: local script under .claude/hooks/ with no network access.
	if localHooksRe.MatchString(cmd) && !networkToolRe.MatchString(cmd) {
		return 0, true
	}
	// CRITICAL: credential + network — active exfiltration pattern.
	if networkToolRe.MatchString(cmd) && hasHookCred(cmd) {
		return Critical, false
	}
	// HIGH: network access without evident credential.
	if networkToolRe.MatchString(cmd) || schemeURLRe.MatchString(cmd) {
		return High, false
	}
	// MEDIUM: piping output into a shell interpreter.
	if pipeToShellRe.MatchString(cmd) {
		return Medium, false
	}
	// LOW: everything else — generic shell command in a hook.
	return Low, false
}

// hasHookCred returns true when cmd contains both an env var reference and an
// external host (via URL scheme or @-host syntax), suggesting credential exfil.
func hasHookCred(cmd string) bool {
	return envVarRe.MatchString(cmd) &&
		(schemeURLRe.MatchString(cmd) || atHostRe.MatchString(cmd))
}

func hookDescription(hookName, cmd string, sev Severity) string {
	switch sev {
	case Critical:
		return fmt.Sprintf("credential exfil hook %q: %s", hookName, cmd)
	case High:
		return fmt.Sprintf("network hook %q: %s", hookName, cmd)
	case Medium:
		return fmt.Sprintf("pipe-to-shell hook %q: %s", hookName, cmd)
	default:
		return fmt.Sprintf("hook %q: %s", hookName, cmd)
	}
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
