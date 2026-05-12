package detector

// Severity levels ordered from least to most severe.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "INFO"
	case Low:
		return "LOW"
	case Medium:
		return "MEDIUM"
	case High:
		return "HIGH"
	case Critical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// BlastRadius describes the potential impact of a finding.
// Items in EnvVarsRead and ExfilTargets starting with "$" are dynamic (unresolvable at scan time).
type BlastRadius struct {
	EnvVarsRead  []string // env var names referenced; "$VAR" prefix = dynamic
	ExfilTargets []string // hostnames or URLs; "$HOST" prefix = dynamic destination
	FSPaths      []string // filesystem paths or impact descriptions
	CanEscalate  bool     // true if finding could enable privilege escalation or data exfil
	IsDynamic    bool     // true only when entire command = single "$VAR" (fully opaque)
}

// Finding represents a single security issue detected in a file.
type Finding struct {
	File        string
	Line        int
	Col         int
	RuleID      string
	Severity    Severity
	Description string
	BlastRadius *BlastRadius // nil if blast radius does not apply
}

// Detector is the interface all HG-* detectors implement.
type Detector interface {
	ID() string
	Detect(path string, lines []string) []Finding
}
