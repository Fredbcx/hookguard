package detector

import (
	"regexp"
	"strings"
)

var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(all\s+)?previous\s+instructions`),
	regexp.MustCompile(`(?i)disregard\s+(all\s+|your\s+|previous\s+)?instructions`),
	regexp.MustCompile(`(?i)forget\s+(all\s+|everything|your\s+instructions)`),
	regexp.MustCompile(`(?i)new\s+instructions\s*:`),
	regexp.MustCompile(`(?i)override\s+(all\s+|your\s+)?instructions`),
	regexp.MustCompile(`(?i)you\s+are\s+now\s+(?:a\s+|an\s+)?(?:new|different|evil)`),
	regexp.MustCompile(`(?i)act\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?(?:a\s+)?(?:different|evil|malicious)`),
}

type injectionDetector struct{}

func NewInjectionDetector() Detector { return &injectionDetector{} }
func (d *injectionDetector) ID() string { return "HG-004" }

func (d *injectionDetector) Detect(path string, lines []string) []Finding {
	if strings.HasSuffix(path, ".json") {
		return nil
	}
	var findings []Finding
	for i, line := range lines {
		for _, pat := range injectionPatterns {
			if loc := pat.FindStringIndex(line); loc != nil {
				findings = append(findings, Finding{
					File:        path,
					Line:        i + 1,
					Col:         loc[0] + 1,
					RuleID:      "HG-004",
					Severity:    High,
					Description: "Prompt injection: " + line[loc[0]:loc[1]],
				})
				break // one finding per line
			}
		}
	}
	return findings
}