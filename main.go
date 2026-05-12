package main

import (
	"fmt"
	"os"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("hookguard %s (%s, built %s)\n", version, commit, date)
		return
	}
	fmt.Fprintf(os.Stderr, "hookguard %s\n", version)
	fmt.Fprintf(os.Stderr, "Usage: hookguard scan <path>\n")
	os.Exit(1)
}
