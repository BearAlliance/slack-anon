# Slack Anon

A tool to anonymize Slack messages.

This tool ingests a slack export and anonymizes the messages.

## Features

It replaces:

- Usernames with generic names
- Emails with generic email addresses
- User profile information with generic placeholders

It creates an internal map of UserIDs to preserve continuity of the anonymized messages.

## Development

The `test-data/` directory contains a sample Slack export.
