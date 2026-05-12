package render

import (
	"fmt"
	"strings"

	"github.com/fatih/color"
	"github.com/Fredbcx/hookguard/internal/detector"
)

const (
	indent       = "  "
	labelWidth   = 20
	minInner     = 50
	summaryWidth = 44
	// blastTitleWidth = utf8.RuneCountInString("═ BLAST RADIUS ")
	// ═ is 1 rune, space is 1, "BLAST RADIUS" is 12, space is 1 = 15 total
	blastTitleWidth = 15
)

var (
	colCritical = color.New(color.FgRed, color.Bold)
	colHigh     = color.New(color.FgYellow)
	colMedium   = color.New(color.FgCyan)
	colLow      = color.New(color.FgWhite)
	colDim      = color.New(color.Faint)
	colBold     = color.New(color.Bold)
	colBoldRed  = color.New(color.FgRed, color.Bold)
	colGreen    = color.New(color.FgGreen, color.Bold)
)

func sevColor(s detector.Severity) *color.Color {
	switch s {
	case detector.Critical:
		return colCritical
	case detector.High:
		return colHigh
	case detector.Medium:
		return colMedium
	default:
		return colLow
	}
}

func hasBlastContent(br *detector.BlastRadius) bool {
	if br == nil {
		return false
	}
	return len(br.EnvVarsRead) > 0 || len(br.ExfilTargets) > 0 ||
		len(br.FSPaths) > 0 || br.CanEscalate || br.IsDynamic
}

// Findings prints all findings with blast radius blocks and a trailing summary.
func Findings(findings []detector.Finding) {
	if len(findings) == 0 {
		colGreen.Println("✓ No issues found")
		return
	}
	for _, f := range findings {
		printFinding(f)
	}
	printSummary(findings)
}

func printFinding(f detector.Finding) {
	sevColor(f.Severity).Printf(
		"%s:%d:%d [%s] %s: %s\n",
		f.File, f.Line, f.Col, f.RuleID, f.Severity, f.Description,
	)
	if hasBlastContent(f.BlastRadius) {
		renderBlastRadius(f.BlastRadius)
	}
}

type blastRow struct {
	label      string
	value      string
	valueIsRed bool
}

func buildRows(br *detector.BlastRadius) []blastRow {
	var rows []blastRow
	if len(br.EnvVarsRead) > 0 {
		rows = append(rows, blastRow{"credentials leaked", strings.Join(br.EnvVarsRead, ", "), false})
	}
	if len(br.ExfilTargets) > 0 {
		rows = append(rows, blastRow{"exfil destination", strings.Join(br.ExfilTargets, ", "), false})
	}
	if len(br.FSPaths) > 0 {
		rows = append(rows, blastRow{"filesystem access", strings.Join(br.FSPaths, ", "), false})
	}
	if br.CanEscalate {
		rows = append(rows, blastRow{"can escalate", "YES", true})
	}
	if br.IsDynamic {
		rows = append(rows, blastRow{"dynamic command", "WARNING: $VAR expansion", false})
	}
	return rows
}

func renderBlastRadius(br *detector.BlastRadius) {
	rows := buildRows(br)
	if len(rows) == 0 {
		return
	}

	// Compute inner width.
	// Visual columns per row: 2 + labelWidth + 5("→  " = arrow+2spaces+leading2) + len(value) + 2(trailing pad)
	innerW := minInner
	for _, r := range rows {
		w := 2 + labelWidth + 5 + len(r.value) + 2
		if w > innerW {
			innerW = w
		}
	}

	// Top: ╔═ BLAST RADIUS ════...═╗
	const blastTitle = "═ BLAST RADIUS "
	top := "╔" + blastTitle + strings.Repeat("═", innerW-blastTitleWidth) + "╗"
	colDim.Print(indent + top)
	fmt.Println()

	for _, r := range rows {
		// visual cols: 2 + labelWidth + 5 (two spaces + arrow + two spaces) + len(value)
		visualLen := 2 + labelWidth + 5 + len(r.value)
		padLen := innerW - visualLen
		if padLen < 0 {
			padLen = 0
		}

		colDim.Print(indent + "║")
		colDim.Printf("  %-*s  →  ", labelWidth, r.label)
		if r.valueIsRed {
			colBoldRed.Print(r.value)
		} else {
			colBold.Print(r.value)
		}
		fmt.Print(strings.Repeat(" ", padLen))
		colDim.Print("║")
		fmt.Println()
	}

	// Bottom: ╚════...════╝
	bottom := "╚" + strings.Repeat("═", innerW) + "╝"
	colDim.Print(indent + bottom)
	fmt.Println()
	fmt.Println()
}

func printSummary(findings []detector.Finding) {
	counts := map[detector.Severity]int{}
	files := map[string]bool{}
	for _, f := range findings {
		counts[f.Severity]++
		files[f.File] = true
	}

	fmt.Println()

	header := "── SUMMARY "
	colDim.Printf("%s%s%s\n", indent, header, strings.Repeat("─", summaryWidth-len(header)))

	fmt.Printf("%s", indent)
	colCritical.Printf("CRITICAL  %d", counts[detector.Critical])
	fmt.Print("    ")
	colHigh.Printf("HIGH  %d", counts[detector.High])
	fmt.Print("    ")
	colMedium.Printf("MEDIUM  %d", counts[detector.Medium])
	fmt.Println()

	total := len(findings)
	totalFiles := len(files)
	footer := fmt.Sprintf("── %d finding%s in %d file%s ",
		total, pluralS(total), totalFiles, pluralS(totalFiles))
	padLen := summaryWidth - len(footer)
	if padLen < 0 {
		padLen = 0
	}
	colDim.Printf("%s%s%s\n", indent, footer, strings.Repeat("─", padLen))
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
