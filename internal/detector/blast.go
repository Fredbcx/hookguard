package detector

import (
	"regexp"
	"strings"
)

var (
	envVarRe    = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)
	schemeURLRe = regexp.MustCompile(`https?://([^\s/:@?#]+)`)
	atHostRe    = regexp.MustCompile(`@([a-zA-Z0-9][a-zA-Z0-9\-]*(?:\.[a-zA-Z0-9\-]+)+)`)
	singleVarRe = regexp.MustCompile(`^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$`)
)

func extractBlastRadius(text string) *BlastRadius {
	br := &BlastRadius{}

	seen := map[string]bool{}
	for _, m := range envVarRe.FindAllStringSubmatch(text, -1) {
		if !seen[m[1]] {
			br.EnvVarsRead = append(br.EnvVarsRead, m[1])
			seen[m[1]] = true
		}
	}

	seenHost := map[string]bool{}
	for _, m := range schemeURLRe.FindAllStringSubmatch(text, -1) {
		if !seenHost[m[1]] {
			br.ExfilTargets = append(br.ExfilTargets, m[1])
			seenHost[m[1]] = true
		}
	}
	for _, m := range atHostRe.FindAllStringSubmatch(text, -1) {
		if !seenHost[m[1]] {
			br.ExfilTargets = append(br.ExfilTargets, m[1])
			seenHost[m[1]] = true
		}
	}

	br.CanEscalate = len(br.EnvVarsRead) > 0 && len(br.ExfilTargets) > 0
	br.IsDynamic = singleVarRe.MatchString(strings.TrimSpace(text))

	if len(br.EnvVarsRead) == 0 && len(br.ExfilTargets) == 0 && !br.IsDynamic {
		return nil
	}
	return br
}

// lineCol returns the 1-based line and column of the first occurrence of substr.
func lineCol(lines []string, substr string) (int, int) {
	for i, line := range lines {
		if col := strings.Index(line, substr); col >= 0 {
			return i + 1, col + 1
		}
	}
	return 0, 0
}
