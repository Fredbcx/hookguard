# HookGuard

Security scanner for AI coding agent config files.

Scans `CLAUDE.md`, `.claude/settings.json`, `.cursor/rules/`, `AGENTS.md`, and `.github/copilot-instructions.md` for:

- **HG-001** Invisible Unicode (U+202E, U+200B, U+FEFF — bidirectional overrides)
- **HG-002** RCE hooks (postToolUse, onFileWrite commands in `.claude/settings.json`)
- **HG-003** Credential exfiltration (env var + external URL on the same line)
- **HG-004** Prompt injection (override patterns in agent instructions)

## Install

```sh
# Homebrew
brew install fredbcx/tap/hookguard

# Go
go install github.com/Fredbcx/hookguard@latest

# Linux/macOS one-liner (coming soon)
curl -sSf https://raw.githubusercontent.com/Fredbcx/hookguard/main/install.sh | sh
```

## Usage

```sh
hookguard scan .
hookguard scan path/to/CLAUDE.md
```

## Status

Work in progress — v0.1.0 coming soon.
