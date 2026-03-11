# slack-anon

A CLI tool that ingests a Slack workspace export and anonymizes it by replacing user identities with generic placeholders, while preserving message continuity and thread structure.

## What it does

- Replaces real names, usernames, and emails with `User 1`, `user1`, `user1@example.com`, etc.
- Replaces Slack user IDs with consistent anonymous IDs (`UANON00001`, `UANON00002`, …) — the same real user always maps to the same anonymous ID across all files
- Redacts avatar image URLs, file attachment URLs, API tokens, and workspace-specific permalinks
- Preserves channel names, message timestamps, thread structure, reactions, and all non-identity content

## Installation

```bash
go install slack-anon/cmd/slack-anon@latest
```

Or build from source:

```bash
git clone https://github.com/your-org/slack-anon
cd slack-anon
go build -o slack-anon ./cmd/slack-anon
```

## Usage

```
slack-anon -o <output-dir> [flags] <path> [<path>...]
```

Paths can be files or directories. Directories are walked recursively for `.json` files.

### Flags

| Flag                     | Description |
|--------------------------|-------------|
| `-o <dir>`               | Output directory (required). Cleared on each run. |
| `--keep-channels <list>` | Comma-separated channel names to include. Root-level files (users, channels, logs) are always included. Default: include all. |
| `--minimize`             | Strip redundant fields to reduce file size. Removes `blocks`, `client_msg_id`, `team`/`user_team`/`source_team`, `reply_users`, `is_locked`, avatar images, and the `users` array from reactions. |

### Examples

Anonymize an entire export:
```bash
slack-anon -o ./output ./my-slack-export/
```

Only include specific channels:
```bash
slack-anon -o ./output --keep-channels "general,engineering" ./my-slack-export/
```

Anonymize and minimize output size:
```bash
slack-anon -o ./output --minimize ./my-slack-export/
```

## Export structure

The tool expects a standard Slack export layout:

```
export/
  users.json
  channels.json
  integration_logs.json
  general/
    2024-01-15.json
    2024-01-16.json
  random/
    2024-01-15.json
  ...
```

If `users.json` is present it is loaded first to ensure deterministic anonymous ID assignment (the order users appear in `users.json` determines their `UANON` number).

## Development

**Requirements:** Go 1.26+, [golangci-lint](https://golangci-lint.run)

```bash
go build ./...                          # Build
go test ./...                           # Test
go vet ./...                            # Vet
golangci-lint run ./...                 # Lint
go run ./cmd/slack-anon -o output testdata/   # Run against synthetic test data
```

### Project layout

```
cmd/slack-anon/main.go      # CLI entry point
internal/anonymize/
  mapper.go                 # UserMapper: ID → anonymous ID mapping
  transform.go              # JSON transformation (recursive, untyped)
  transform_test.go         # Unit tests
  e2e_test.go               # End-to-end pipeline tests
testdata/                   # Synthetic export safe to commit (used by tests)
test-data/                  # Real export for local dev (gitignored)
```

### Test data

`testdata/` contains a fully synthetic Slack export with fictional names and placeholder URLs. It is used by the test suite and is safe to commit.

If you want to run against a real export locally, place it in `test-data/` (gitignored).

### CI

GitHub Actions runs build, tests, and lint on every push to `main` and on pull requests. See `.github/workflows/ci.yaml`.
