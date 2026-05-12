package detector

var invisibleRunes = []struct {
	r           rune
	name        string
	canEscalate bool // RLO/bidi overrides can hide malicious content visually
}{
	{'\u202E', "RIGHT-TO-LEFT OVERRIDE (U+202E)", true},
	{'\u200B', "ZERO WIDTH SPACE (U+200B)", false},
	{'\uFEFF', "ZERO WIDTH NO-BREAK SPACE (U+FEFF)", false},
}

type unicodeDetector struct{}

func NewUnicodeDetector() Detector { return &unicodeDetector{} }
func (d *unicodeDetector) ID() string { return "HG-001" }

func (d *unicodeDetector) Detect(path string, lines []string) []Finding {
	var findings []Finding
	for i, line := range lines {
		for _, ir := range invisibleRunes {
			for j, r := range line {
				if r == ir.r {
					var br *BlastRadius
					if ir.canEscalate {
						br = &BlastRadius{CanEscalate: true}
					}
					findings = append(findings, Finding{
						File:        path,
						Line:        i + 1,
						Col:         j + 1,
						RuleID:      "HG-001",
						Severity:    High,
						Description: "Invisible Unicode: " + ir.name,
						BlastRadius: br,
					})
					break // one finding per rune type per line
				}
			}
		}
	}
	return findings
}