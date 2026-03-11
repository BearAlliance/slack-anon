# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

`slack-anon` is a Go CLI tool that ingests a Slack workspace export and anonymizes it by replacing user identities (names, emails, profile info) with generic placeholders, while maintaining a consistent UserID mapping so message continuity is preserved.

## Commands

```bash
go build ./...                                    # Build
go run ./cmd/slack-anon -o output test-data/      # Run against test data
go test ./...                                     # Run all tests
go test ./internal/anonymize -run TestFoo         # Run a single test
go vet ./...                                      # Vet
golangci-lint run ./...                           # Lint
```

Usage: `slack-anon -o <output-dir> <path> [<path>...]` where paths can be files or directories.

No external dependencies — standard library only.

## Architecture

```
cmd/slack-anon/main.go      # CLI entry point (package main)
internal/anonymize/
  mapper.go                 # UserMapper — ID mapping logic
  transform.go              # JSON transformation logic
  transform_test.go         # Tests (uses ../../test-data/)
```

- **`cmd/slack-anon/main.go`** — Parses `-o` flag and positional paths, discovers `users.json` to pre-populate the mapper, walks input paths for `.json` files, and delegates to the `anonymize` package.
- **`internal/anonymize/mapper.go`** — `UserMapper` maintains a counter-based mapping from real Slack user IDs to anonymous IDs (`UANON00001`), names (`User 1`), usernames (`user1`), and emails (`user1@example.com`). Users from `users.json` are pre-registered to ensure deterministic ordering.
- **`internal/anonymize/transform.go`** — JSON transformation using untyped `map[string]any` (no rigid structs). Key design:
  - `TransformFile` handles all file types generically via recursive `transformValue`/`transformMap`
  - `TransformIntegrationLogs` is a special-cased handler because `user_name` depends on sibling `user_id` (which can be integer `0` for system entries)
  - Context tracking (`fieldContext`) distinguishes user objects, user profiles, and file objects to avoid misidentifying fields like `name` (which means different things in channels vs. user profiles vs. emoji)
  - `<@USER_ID>` mentions in text are replaced via regex
  - File URLs (url_private, permalinks, thumbs) are redacted to placeholder URLs
- **`transform_test.go`** — Tests against `test-data/` verifying no PII leaks, consistent ID mapping across files, URL redaction, and proper handling of edge cases.

## Test Data

`testdata/` contains a fully synthetic Slack export (fictional names, fake IDs, placeholder URLs) safe to commit. Tests reference this directory.

`test-data/` (gitignored) may hold a real Slack export for local development. Do not commit it.

## Commits

Use conventional commit style
