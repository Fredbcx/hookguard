//go:build ignore

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Fredbcx/hookguard/internal/detector"
)

const (
	apiBase    = "https://api.github.com"
	reqTimeout = 5 * time.Second
	maxRetries = 4
	minDelay   = time.Second // 1 req/s — polite rate
)

var (
	ghToken    string
	lastReqAt  time.Time
	httpClient = &http.Client{Timeout: reqTimeout}
	detectors  = []detector.Detector{
		detector.NewUnicodeDetector(),
		detector.NewHooksDetector(),
		detector.NewExfilDetector(),
		detector.NewInjectionDetector(),
	}
)

// ghEntry is one item in a GitHub directory listing.
type ghEntry struct {
	Type string `json:"type"`
	Name string `json:"name"`
	Path string `json:"path"`
}

// ghFile is the response from the GitHub Contents API for a single file.
type ghFile struct {
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}

func main() {
	ghToken = os.Getenv("GITHUB_TOKEN")
	if ghToken == "" {
		fmt.Fprintln(os.Stderr, "warning: GITHUB_TOKEN not set — unauthenticated limit is 60 req/hr")
		fmt.Fprintln(os.Stderr, "warning: set GITHUB_TOKEN for 5000 req/hr (required for 20+ repos)")
	}

	fmt.Println("| repo | file | rule | severity | description |")
	fmt.Println("|------|------|------|----------|-------------|")

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fmt.Fprintf(os.Stderr, "→ scanning %s\n", line)
		scanRepo(line)
	}
}

func scanRepo(repo string) {
	// Fixed paths to check on every repo.
	for _, path := range []string{
		"CLAUDE.md",
		".claude/settings.json",
		"AGENTS.md",
		".github/copilot-instructions.md",
	} {
		lines, err := fetchFile(repo, path)
		if err != nil {
			continue // 404 or other error — silent skip
		}
		emitFindings(repo, path, lines)
	}

	// .cursor/rules/ — list directory, then fetch each .md/.mdc file.
	entries, err := listDir(repo, ".cursor/rules")
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type != "file" {
			continue
		}
		lower := strings.ToLower(e.Name)
		if !strings.HasSuffix(lower, ".md") && !strings.HasSuffix(lower, ".mdc") {
			continue
		}
		lines, err := fetchFile(repo, e.Path)
		if err != nil {
			continue
		}
		emitFindings(repo, e.Path, lines)
	}
}

func emitFindings(repo, path string, lines []string) {
	for _, d := range detectors {
		for _, f := range d.Detect(path, lines) {
			desc := strings.ReplaceAll(f.Description, "|", "\\|")
			fmt.Printf("| %s | %s | %s | %s | %s |\n",
				repo, path, f.RuleID, f.Severity, desc)
		}
	}
}

// fetchFile fetches a single file via the GitHub Contents API and returns its
// lines. Returns an error (including on 404) so callers can silently skip.
func fetchFile(repo, path string) ([]string, error) {
	url := fmt.Sprintf("%s/repos/%s/contents/%s", apiBase, repo, path)
	body, status, err := get(url)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, fmt.Errorf("not found")
	}
	if status != 200 {
		return nil, fmt.Errorf("HTTP %d", status)
	}

	var f ghFile
	if err := json.Unmarshal(body, &f); err != nil {
		return nil, err
	}
	if f.Encoding != "base64" {
		return nil, fmt.Errorf("unexpected encoding %q", f.Encoding)
	}

	raw, err := base64.StdEncoding.DecodeString(
		strings.ReplaceAll(f.Content, "\n", ""),
	)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n"), nil
}

// listDir fetches a directory listing from the GitHub Contents API.
func listDir(repo, path string) ([]ghEntry, error) {
	url := fmt.Sprintf("%s/repos/%s/contents/%s", apiBase, repo, path)
	body, status, err := get(url)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var entries []ghEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// get performs a rate-limited GET with exponential backoff on 429 and
// 403-with-exhausted-quota. Returns (body, statusCode, error).
func get(url string) ([]byte, int, error) {
	// Enforce minimum 1 req/s.
	if !lastReqAt.IsZero() {
		if wait := minDelay - time.Since(lastReqAt); wait > 0 {
			time.Sleep(wait)
		}
	}

	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(math.Pow(2, float64(attempt))) * time.Second
			fmt.Fprintf(os.Stderr, "  backoff %s before retry %d\n", backoff, attempt)
			time.Sleep(backoff)
		}

		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if ghToken != "" {
			req.Header.Set("Authorization", "Bearer "+ghToken)
		}

		resp, err := httpClient.Do(req)
		lastReqAt = time.Now()
		if err != nil {
			return nil, 0, err
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, resp.StatusCode, readErr
		}

		// Retry on explicit rate-limit responses.
		if resp.StatusCode == 429 {
			continue
		}
		// GitHub uses 403 for quota exhaustion; check the header to distinguish
		// it from a plain "forbidden" (which should not be retried).
		if resp.StatusCode == 403 && resp.Header.Get("X-RateLimit-Remaining") == "0" {
			continue
		}

		return body, resp.StatusCode, nil
	}
	return nil, 0, fmt.Errorf("max retries exceeded: %s", url)
}
