package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/Fredbcx/hookguard/internal/detector"
	"github.com/Fredbcx/hookguard/internal/scanner"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	args := os.Args[1:]

	if len(args) == 1 && args[0] == "--version" {
		fmt.Printf("hookguard %s (%s, built %s)\n", version, commit, date)
		return
	}

	if len(args) < 2 || args[0] != "scan" {
		fmt.Fprintf(os.Stderr, "hookguard %s\n", version)
		fmt.Fprintf(os.Stderr, "Usage: hookguard scan <path>\n")
		os.Exit(1)
	}

	path := args[1]
	findings, err := scanner.ScanPath(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	if len(findings) == 0 {
		fmt.Printf("hookguard: no issues found in %s\n", path)
		return
	}

	for _, f := range findings {
		printFinding(f)
	}
	os.Exit(1)
}

func printFinding(f detector.Finding) {
	fmt.Printf("%s:%d:%d [%s] %s: %s\n",
		f.File, f.Line, f.Col, f.RuleID, f.Severity, f.Description)
	if br := f.BlastRadius; br != nil {
		if len(br.EnvVarsRead) > 0 {
			fmt.Printf("  env vars: %s\n", strings.Join(br.EnvVarsRead, ", "))
		}
		if len(br.ExfilTargets) > 0 {
			fmt.Printf("  targets:  %s\n", strings.Join(br.ExfilTargets, ", "))
		}
	}
}