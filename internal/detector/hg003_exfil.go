package detector

import "regexp"

var (
	envVarInLineRe = regexp.MustCompile(`\$\{?[A-Za-z_][A-Za-z0-9_]*\}?`)
	exfilTargetRe  = regexp.MustCompile(`(?:https?://|@)[a-zA-Z0-9][a-zA-Z0-9\-]*(?:\.[a-zA-Z0-9\-]+)+`)
)

type exfilDetector struct{}

func NewExfilDetector() Detector { return &exfilDetector{} }
func (d *exfilDetector) ID() string { return "HG-003" }

func (d *exfilDetector) Detect(path string, lines []string) []Finding {
	var findings []Finding
	for i, line := range lines {
		if envVarInLineRe.MatchString(line) && exfilTargetRe.MatchString(line) {
			findings = append(findings, Finding{
				File:        path,
				Line:        i + 1,
				Col:         1,
				RuleID:      "HG-003",
				Severity:    High,
				Description: "Credential exfiltration: env var + external target on same line",
				BlastRadius: extractBlastRadius(line),
			})
		}
	}
	return findings
}