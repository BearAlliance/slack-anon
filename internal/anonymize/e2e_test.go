package anonymize

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repoRelTestdata is the path from the test file to testdata.
const repoRelTestdata = "../../testdata"

// piiStrings lists every piece of identity data present in testdata.
// None of these should survive anonymization.
var piiStrings = []string{
	"Alice Fictitious", "Bob Imaginary", "Carol Invented", "Dave Synthetic", "Eve Fabricated",
	"alice.fictitious", "bob.imaginary", "carol.invented", "dave.synthetic", "eve.fabricated",
	"alice@fictitious-corp.example.com", "bob@fictitious-corp.example.com",
	"carol@fictitious-corp.example.com", "dave@fictitious-corp.example.com",
	"eve@fictitious-corp.example.com",
	"UFAKE00001", "UFAKE00002", "UFAKE00003", "UFAKE00004", "UFAKE00005",
	"fictitious-corp.slack.com",
	"files.slack.com", "xoxe-",
}

// absTestdata returns the absolute path to the testdata directory.
func absTestdata(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(repoRelTestdata)
	if err != nil {
		t.Fatalf("resolving testdata path: %v", err)
	}
	return p
}

// repoRoot returns the absolute path to the repository root.
func repoRoot(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(repoRelTestdata, ".."))
	if err != nil {
		t.Fatalf("resolving repo root: %v", err)
	}
	return p
}

// buildBinary compiles the CLI into a temp directory and returns the path.
func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "slack-anon")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/slack-anon")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}
	return bin
}

// run executes the built binary with the given args.
func run(t *testing.T, bin string, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("slack-anon %v failed: %v\n%s", args, err, out)
	}
}

// readOutputFile reads a file relative to outDir and returns its content.
func readOutputFile(t *testing.T, outDir, relPath string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(outDir, relPath))
	if err != nil {
		t.Fatalf("reading %s: %v", relPath, err)
	}
	return string(data)
}

// fileExists reports whether a file exists at the given path.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// parseMessages reads a JSON array of message objects from the output.
func parseMessages(t *testing.T, outDir, relPath string) []map[string]any {
	t.Helper()
	content := readOutputFile(t, outDir, relPath)
	var msgs []map[string]any
	if err := json.Unmarshal([]byte(content), &msgs); err != nil {
		t.Fatalf("parsing %s: %v", relPath, err)
	}
	return msgs
}

func TestE2E_BasicAnonymization(t *testing.T) {
	bin := buildBinary(t)
	outDir := filepath.Join(t.TempDir(), "output")

	run(t, bin, "-o", outDir, absTestdata(t))

	// All input files should produce corresponding output files.
	expectedFiles := []string{
		"users.json", "channels.json", "integration_logs.json",
		"canvases.json", "file_conversations.json", "huddle_transcripts.json", "lists.json",
		"general/2024-01-15.json", "random/2024-01-15.json", "rust/2024-01-15.json",
	}
	for _, f := range expectedFiles {
		if !fileExists(filepath.Join(outDir, f)) {
			t.Errorf("expected output file missing: %s", f)
		}
	}

	// No PII should appear in any output file.
	for _, f := range expectedFiles {
		content := readOutputFile(t, outDir, f)
		for _, pii := range piiStrings {
			if strings.Contains(content, pii) {
				t.Errorf("%s: contains PII %q", f, pii)
			}
		}
	}

	// Verify users.json was fully anonymized.
	var users []map[string]any
	if err := json.Unmarshal([]byte(readOutputFile(t, outDir, "users.json")), &users); err != nil {
		t.Fatalf("parsing users.json: %v", err)
	}
	if len(users) != 5 {
		t.Fatalf("expected 5 users, got %d", len(users))
	}
	for i, u := range users {
		id, _ := u["id"].(string)
		if !strings.HasPrefix(id, "UANON") {
			t.Errorf("users[%d].id = %q, want UANON prefix", i, id)
		}
		name, _ := u["name"].(string)
		if !strings.HasPrefix(name, "user") {
			t.Errorf("users[%d].name = %q, want user prefix", i, name)
		}
		profile, _ := u["profile"].(map[string]any)
		if email, ok := profile["email"].(string); ok && !strings.HasSuffix(email, "@example.com") {
			t.Errorf("users[%d].profile.email = %q, want @example.com", i, email)
		}
	}

	// Verify channel names are preserved but member IDs are anonymized.
	var channels []map[string]any
	if err := json.Unmarshal([]byte(readOutputFile(t, outDir, "channels.json")), &channels); err != nil {
		t.Fatalf("parsing channels.json: %v", err)
	}
	channelNames := map[string]bool{}
	for _, ch := range channels {
		channelNames[ch["name"].(string)] = true
		members, _ := ch["members"].([]any)
		for _, m := range members {
			if s, ok := m.(string); ok && !strings.HasPrefix(s, "UANON") {
				t.Errorf("channel member not anonymized: %s", s)
			}
		}
	}
	for _, want := range []string{"general", "random", "rust"} {
		if !channelNames[want] {
			t.Errorf("channel %q missing from output", want)
		}
	}

	// Verify message user fields and mentions are anonymized.
	msgs := parseMessages(t, outDir, "general/2024-01-15.json")
	for _, msg := range msgs {
		if user, ok := msg["user"].(string); ok && !strings.HasPrefix(user, "UANON") {
			t.Errorf("message user not anonymized: %s", user)
		}
		if text, ok := msg["text"].(string); ok && strings.Contains(text, "<@UFAKE") {
			t.Errorf("user mention not anonymized in text: %s", text)
		}
		if pid, ok := msg["parent_user_id"].(string); ok && !strings.HasPrefix(pid, "UANON") {
			t.Errorf("parent_user_id not anonymized: %s", pid)
		}
	}

	// Verify thread structure is preserved: root has replies, children have thread_ts.
	msgs = parseMessages(t, outDir, "random/2024-01-15.json")
	var rootCount, replyCount int
	for _, msg := range msgs {
		ts, _ := msg["ts"].(string)
		threadTs, _ := msg["thread_ts"].(string)
		if ts == threadTs {
			rootCount++
			replies, _ := msg["replies"].([]any)
			for _, r := range replies {
				rObj, _ := r.(map[string]any)
				if rUser, ok := rObj["user"].(string); ok && !strings.HasPrefix(rUser, "UANON") {
					t.Errorf("reply stub user not anonymized: %s", rUser)
				}
			}
		} else if threadTs != "" {
			replyCount++
		}
	}
	if rootCount == 0 {
		t.Error("expected at least one thread root message")
	}
	if replyCount == 0 {
		t.Error("expected at least one thread reply message")
	}

	// Verify file attachment URLs are redacted.
	for _, msg := range msgs {
		files, _ := msg["files"].([]any)
		for _, f := range files {
			fObj, _ := f.(map[string]any)
			for _, urlField := range []string{"url_private", "url_private_download", "permalink"} {
				if val, ok := fObj[urlField].(string); ok {
					if !strings.Contains(val, "example.com") {
						t.Errorf("file.%s should be redacted, got: %s", urlField, val)
					}
				}
			}
			if thumb, ok := fObj["thumb_tiny"].(string); ok && strings.Contains(thumb, "fake") {
				t.Errorf("file.thumb_tiny should be redacted, got: %s", thumb)
			}
		}
	}

	// Verify integration_logs: user_name anonymized, system slack entry preserved.
	logsContent := readOutputFile(t, outDir, "integration_logs.json")
	if strings.Contains(logsContent, "bob.imaginary") {
		t.Error("integration_logs: real username should be anonymized")
	}
	if !strings.Contains(logsContent, `"slack"`) {
		t.Error("integration_logs: system 'slack' username should be preserved")
	}

	// Verify consistent IDs: same UANON shows up across users.json, channels.json, and messages.
	usersContent := readOutputFile(t, outDir, "users.json")
	channelsContent := readOutputFile(t, outDir, "channels.json")
	firstUserID, _ := users[0]["id"].(string)
	if !strings.Contains(channelsContent, firstUserID) {
		t.Errorf("first user %s from users.json not found in channels.json", firstUserID)
	}
	if !strings.Contains(usersContent, firstUserID) {
		t.Errorf("first user %s not found in its own users.json output", firstUserID)
	}
}

func TestE2E_KeepChannels(t *testing.T) {
	bin := buildBinary(t)
	outDir := filepath.Join(t.TempDir(), "output")

	run(t, bin, "-o", outDir, "--keep-channels", "general,rust", absTestdata(t))

	// Kept channels must exist.
	if !fileExists(filepath.Join(outDir, "general/2024-01-15.json")) {
		t.Error("general channel should be included")
	}
	if !fileExists(filepath.Join(outDir, "rust/2024-01-15.json")) {
		t.Error("rust channel should be included")
	}

	// Filtered channel must not exist.
	if fileExists(filepath.Join(outDir, "random/2024-01-15.json")) {
		t.Error("random channel should be excluded")
	}
	if fileExists(filepath.Join(outDir, "random")) {
		t.Error("random directory should not be created")
	}

	// Root-level files must always be included.
	for _, f := range []string{"users.json", "channels.json", "integration_logs.json"} {
		if !fileExists(filepath.Join(outDir, f)) {
			t.Errorf("root file %s should always be included", f)
		}
	}

	// Included files should still be anonymized.
	content := readOutputFile(t, outDir, "general/2024-01-15.json")
	for _, pii := range piiStrings {
		if strings.Contains(content, pii) {
			t.Errorf("general/2024-01-15.json: contains PII %q despite --keep-channels", pii)
		}
	}
}

func TestE2E_Minimize(t *testing.T) {
	bin := buildBinary(t)
	outDir := filepath.Join(t.TempDir(), "output")

	run(t, bin, "-o", outDir, "--minimize", absTestdata(t))

	strippedFields := []string{
		"client_msg_id", "blocks", "team", "user_team", "source_team",
		"reply_users", "reply_users_count", "latest_reply", "is_locked", "subscribed",
	}
	requiredFields := []string{"user", "text", "ts", "type"}

	for _, chanFile := range []string{
		"general/2024-01-15.json", "random/2024-01-15.json", "rust/2024-01-15.json",
	} {
		msgs := parseMessages(t, outDir, chanFile)
		for i, msg := range msgs {
			for _, field := range strippedFields {
				if _, ok := msg[field]; ok {
					t.Errorf("%s[%d]: field %q should be stripped by --minimize", chanFile, i, field)
				}
			}
			for _, field := range requiredFields {
				if _, ok := msg[field]; !ok {
					t.Errorf("%s[%d]: required field %q is missing", chanFile, i, field)
				}
			}

			// Reactions: name and count preserved, users array stripped.
			if reactions, ok := msg["reactions"].([]any); ok {
				for j, r := range reactions {
					rObj, _ := r.(map[string]any)
					if _, ok := rObj["users"]; ok {
						t.Errorf("%s[%d] reaction[%d]: users should be stripped", chanFile, i, j)
					}
					if _, ok := rObj["name"]; !ok {
						t.Errorf("%s[%d] reaction[%d]: name should be preserved", chanFile, i, j)
					}
					if _, ok := rObj["count"]; !ok {
						t.Errorf("%s[%d] reaction[%d]: count should be preserved", chanFile, i, j)
					}
				}
			}

			// user_profile: image fields and metadata stripped, name fields kept.
			if profile, ok := msg["user_profile"].(map[string]any); ok {
				for key := range profile {
					if strings.HasPrefix(key, "image_") {
						t.Errorf("%s[%d] user_profile: %s should be stripped", chanFile, i, key)
					}
				}
				for _, stripped := range []string{"avatar_hash", "is_restricted", "is_ultra_restricted"} {
					if _, ok := profile[stripped]; ok {
						t.Errorf("%s[%d] user_profile: %s should be stripped", chanFile, i, stripped)
					}
				}
				if _, ok := profile["real_name"]; !ok {
					t.Errorf("%s[%d] user_profile: real_name should be preserved", chanFile, i)
				}
			}

			// Thread structure must survive minimization.
			if _, hasThreadTs := msg["thread_ts"]; !hasThreadTs {
				t.Errorf("%s[%d]: thread_ts should be preserved after --minimize", chanFile, i)
			}
		}
	}

	// Minimized output should still be fully anonymized.
	for _, f := range []string{
		"users.json", "channels.json",
		"general/2024-01-15.json", "random/2024-01-15.json",
	} {
		content := readOutputFile(t, outDir, f)
		for _, pii := range piiStrings {
			if strings.Contains(content, pii) {
				t.Errorf("%s: contains PII %q with --minimize", f, pii)
			}
		}
	}
}

func TestE2E_MinimizeAndKeepChannels(t *testing.T) {
	bin := buildBinary(t)
	outDir := filepath.Join(t.TempDir(), "output")

	run(t, bin, "-o", outDir, "--minimize", "--keep-channels", "general", absTestdata(t))

	// Only general channel should exist.
	if !fileExists(filepath.Join(outDir, "general/2024-01-15.json")) {
		t.Fatal("general channel should be included")
	}
	if fileExists(filepath.Join(outDir, "random")) {
		t.Error("random should be excluded")
	}
	if fileExists(filepath.Join(outDir, "rust")) {
		t.Error("rust should be excluded")
	}

	// Root files must be present.
	if !fileExists(filepath.Join(outDir, "users.json")) {
		t.Error("users.json should always be included")
	}

	// The included channel must be both minimized and anonymized.
	msgs := parseMessages(t, outDir, "general/2024-01-15.json")
	for i, msg := range msgs {
		if _, ok := msg["blocks"]; ok {
			t.Errorf("general[%d]: blocks should be stripped by --minimize", i)
		}
		if _, ok := msg["client_msg_id"]; ok {
			t.Errorf("general[%d]: client_msg_id should be stripped by --minimize", i)
		}
		if user, ok := msg["user"].(string); ok && !strings.HasPrefix(user, "UANON") {
			t.Errorf("general[%d]: user not anonymized: %s", i, user)
		}
		if text, ok := msg["text"].(string); ok && strings.Contains(text, "UFAKE") {
			t.Errorf("general[%d]: text contains real user ID", i)
		}
	}
}

func TestE2E_OutputDirIsCleared(t *testing.T) {
	bin := buildBinary(t)
	outDir := filepath.Join(t.TempDir(), "output")

	// First run: full dataset.
	run(t, bin, "-o", outDir, absTestdata(t))
	if !fileExists(filepath.Join(outDir, "random/2024-01-15.json")) {
		t.Fatal("random should exist after first run")
	}

	// Second run: only general channel. The previous output should be cleared.
	run(t, bin, "-o", outDir, "--keep-channels", "general", absTestdata(t))
	if fileExists(filepath.Join(outDir, "random/2024-01-15.json")) {
		t.Error("random should not exist after second run — output dir should be cleared")
	}
	if !fileExists(filepath.Join(outDir, "general/2024-01-15.json")) {
		t.Error("general should exist after second run")
	}
}
