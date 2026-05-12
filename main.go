package main

import (
	"fmt"
	"os"

	"github.com/Fredbcx/hookguard/internal/render"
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

	render.Findings(findings)

	if len(findings) > 0 {
		os.Exit(1)
	}
}
