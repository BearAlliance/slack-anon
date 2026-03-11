package anonymize

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// piiStrings lists every piece of real identity data present in testdata.
// None of these should appear in any transformed output.
var piiStrings = []string{
	// real names
	"Alice Fictitious", "Bob Imaginary", "Carol Invented", "Dave Synthetic", "Eve Fabricated",
	// usernames
	"alice.fictitious", "bob.imaginary", "carol.invented", "dave.synthetic", "eve.fabricated",
	// emails
	"alice@fictitious-corp.example.com", "bob@fictitious-corp.example.com",
	"carol@fictitious-corp.example.com", "dave@fictitious-corp.example.com",
	"eve@fictitious-corp.example.com",
	// raw user IDs
	"UFAKE00001", "UFAKE00002", "UFAKE00003", "UFAKE00004", "UFAKE00005",
	// workspace-identifying URLs
	"fictitious-corp.slack.com", "fictitious-corp.example.com",
	// Slack file-hosting URLs and tokens
	"files.slack.com", "xoxe-",
}

// runPipeline loads users from testdata, transforms every JSON file, and
// returns a map of relative-path → output content.
func runPipeline(t *testing.T, m *UserMapper) map[string]string {
	t.Helper()

	if err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json")); err != nil {
		t.Fatalf("LoadUsersFile: %v", err)
	}

	outDir := t.TempDir()
	outputs := make(map[string]string)

	err := filepath.WalkDir(testDataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
			return err
		}

		rel, _ := filepath.Rel(testDataDir, path)
		outPath := filepath.Join(outDir, rel)
		if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
			return err
		}

		if filepath.Base(path) == "integration_logs.json" {
			err = TransformIntegrationLogs(m, path, outPath)
		} else {
			err = TransformFile(m, path, outPath)
		}
		if err != nil {
			t.Errorf("transform %s: %v", rel, err)
			return nil
		}

		data, err := os.ReadFile(outPath)
		if err != nil {
			return err
		}
		outputs[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("walking testdata: %v", err)
	}
	return outputs
}

// TestE2EFullDataset runs the complete pipeline over all testdata files and
// verifies: no PII leaks in any file, UANON IDs are used consistently across
// files, thread structure is preserved with mapped IDs, and file URLs are
// redacted.
func TestE2EFullDataset(t *testing.T) {
	m := NewUserMapper()
	outputs := runPipeline(t, m)

	expectedFiles := []string{
		"users.json",
		"channels.json",
		"integration_logs.json",
		"general/2024-01-15.json",
		"random/2024-01-15.json",
		"rust/2024-01-15.json",
	}
	for _, rel := range expectedFiles {
		if _, ok := outputs[rel]; !ok {
			t.Errorf("expected output file missing: %s", rel)
		}
	}

	// No PII should appear anywhere.
	for rel, content := range outputs {
		for _, pii := range piiStrings {
			if strings.Contains(content, pii) {
				t.Errorf("%s: output contains PII %q", rel, pii)
			}
		}
	}

	// UANON IDs must be present in files that reference users.
	for _, rel := range []string{"users.json", "channels.json", "random/2024-01-15.json"} {
		if !strings.Contains(outputs[rel], "UANON") {
			t.Errorf("%s: expected UANON IDs but found none", rel)
		}
	}

	// The same real ID must map to the same UANON ID across all files.
	aliceAnon := m.AnonID("UFAKE00001")
	for _, rel := range []string{"users.json", "channels.json", "general/2024-01-15.json"} {
		if !strings.Contains(outputs[rel], aliceAnon) {
			t.Errorf("%s: consistent anon ID %s for UFAKE00001 not found", rel, aliceAnon)
		}
	}

	// Thread structure: replies in random channel file must have mapped IDs.
	var messages []map[string]any
	if err := json.Unmarshal([]byte(outputs["random/2024-01-15.json"]), &messages); err != nil {
		t.Fatalf("parsing random output: %v", err)
	}
	for _, msg := range messages {
		// Every message's user field must be a UANON ID.
		if user, ok := msg["user"].(string); ok {
			if !strings.HasPrefix(user, "UANON") {
				t.Errorf("message user field not anonymized: %s", user)
			}
		}
		// Replies stubs must have mapped user IDs.
		if replies, ok := msg["replies"].([]any); ok {
			for _, r := range replies {
				if obj, ok := r.(map[string]any); ok {
					if user, ok := obj["user"].(string); ok {
						if !strings.HasPrefix(user, "UANON") {
							t.Errorf("reply user not anonymized: %s", user)
						}
					}
				}
			}
		}
		// parent_user_id must be mapped.
		if pid, ok := msg["parent_user_id"].(string); ok {
			if !strings.HasPrefix(pid, "UANON") {
				t.Errorf("parent_user_id not anonymized: %s", pid)
			}
		}
		// user_profile must not contain real names.
		if profile, ok := msg["user_profile"].(map[string]any); ok {
			for _, field := range []string{"real_name", "first_name", "name"} {
				if val, ok := profile[field].(string); ok {
					for _, pii := range piiStrings {
						if strings.Contains(val, pii) {
							t.Errorf("user_profile.%s contains PII %q: %s", field, pii, val)
						}
					}
				}
			}
		}
	}

	// File attachments: private URLs, tokens, and permalinks must be redacted.
	for _, msg := range messages {
		files, _ := msg["files"].([]any)
		for _, f := range files {
			obj, _ := f.(map[string]any)
			for key, val := range obj {
				s, ok := val.(string)
				if !ok {
					continue
				}
				for _, pii := range []string{"files.slack.com", "xoxe-", "fictitious-corp.slack.com"} {
					if strings.Contains(s, pii) {
						t.Errorf("file.%s contains %q: %s", key, pii, s)
					}
				}
			}
		}
	}
}

// TestE2EMinimize runs the pipeline with Minimize=true and verifies that
// redundant fields are stripped from message files while core conversational
// fields are preserved.
func TestE2EMinimize(t *testing.T) {
	m := NewUserMapper()
	m.Minimize = true
	outputs := runPipeline(t, m)

	strippedMessageFields := []string{
		"client_msg_id", "blocks", "team", "user_team", "source_team",
		"reply_users_count", "latest_reply", "is_locked", "subscribed",
	}
	requiredMessageFields := []string{"user", "text", "ts", "type"}

	channelFiles := []string{
		"general/2024-01-15.json",
		"random/2024-01-15.json",
		"rust/2024-01-15.json",
	}

	for _, rel := range channelFiles {
		content := outputs[rel]

		var messages []map[string]any
		if err := json.Unmarshal([]byte(content), &messages); err != nil {
			t.Fatalf("%s: parse error: %v", rel, err)
		}

		for i, msg := range messages {
			for _, field := range strippedMessageFields {
				if _, present := msg[field]; present {
					t.Errorf("%s message[%d]: field %q should be stripped", rel, i, field)
				}
			}
			for _, field := range requiredMessageFields {
				if _, present := msg[field]; !present {
					t.Errorf("%s message[%d]: required field %q is missing", rel, i, field)
				}
			}
			// Reactions must exist but must not contain a users array.
			if reactions, ok := msg["reactions"].([]any); ok {
				for j, r := range reactions {
					if obj, ok := r.(map[string]any); ok {
						if _, hasUsers := obj["users"]; hasUsers {
							t.Errorf("%s message[%d] reaction[%d]: users array should be stripped", rel, i, j)
						}
						if _, hasName := obj["name"]; !hasName {
							t.Errorf("%s message[%d] reaction[%d]: name should be preserved", rel, i, j)
						}
					}
				}
			}
			// user_profile must not contain image fields.
			if profile, ok := msg["user_profile"].(map[string]any); ok {
				for key := range profile {
					if strings.HasPrefix(key, "image_") {
						t.Errorf("%s message[%d] user_profile.%s: image field should be stripped", rel, i, key)
					}
				}
			}
		}
	}

	// Non-message root files (users, channels) must still be valid JSON.
	for _, rel := range []string{"users.json", "channels.json", "integration_logs.json"} {
		var v any
		if err := json.Unmarshal([]byte(outputs[rel]), &v); err != nil {
			t.Errorf("%s: invalid JSON after minimize: %v", rel, err)
		}
	}
}
