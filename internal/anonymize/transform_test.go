package anonymize

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testDataDir = "../../testdata"

func TestUserMapperConsistency(t *testing.T) {
	m := NewUserMapper()

	id1 := m.AnonID("UGLMKBTJB")
	id2 := m.AnonID("U02GB42CYFJ")
	id1Again := m.AnonID("UGLMKBTJB")

	if id1 != id1Again {
		t.Errorf("same input should give same output: %s != %s", id1, id1Again)
	}
	if id1 == id2 {
		t.Errorf("different inputs should give different outputs: %s == %s", id1, id2)
	}
}

func TestUserMapperLoadUsers(t *testing.T) {
	m := NewUserMapper()
	err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json"))
	if err != nil {
		t.Fatalf("failed to load users: %v", err)
	}

	if m.counter == 0 {
		t.Fatal("no users loaded")
	}

	// First user in the file should be UANON00001
	id := m.AnonID("UFAKE00001") // first user in test data
	if id != "UANON00001" {
		t.Errorf("first user should be UANON00001, got %s", id)
	}
}

func TestReplaceUserMentions(t *testing.T) {
	m := NewUserMapper()
	m.Add("U02AT274Q8K")
	m.Add("UJ07ZG9K4")

	text := "CC: <@U02AT274Q8K> <@UJ07ZG9K4> since you guys reacted"
	result := replaceUserMentions(m, text)

	if strings.Contains(result, "U02AT274Q8K") {
		t.Error("real user ID should be replaced in mentions")
	}
	if strings.Contains(result, "UJ07ZG9K4") {
		t.Error("real user ID should be replaced in mentions")
	}
	if !strings.Contains(result, "<@UANON") {
		t.Error("should contain anonymous user mentions")
	}
}

func TestTransformFileEndToEnd(t *testing.T) {
	m := NewUserMapper()
	if err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json")); err != nil {
		t.Fatalf("failed to load users: %v", err)
	}

	outDir := t.TempDir()
	inPath := filepath.Join(testDataDir, "random/2024-01-15.json")
	outPath := filepath.Join(outDir, "messages.json")
	if err := TransformFile(m, inPath, outPath); err != nil {
		t.Fatalf("TransformFile failed: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output: %v", err)
	}
	output := string(data)

	realNames := []string{"Alice Fictitious", "Bob Imaginary", "Carol Invented", "Dave Synthetic", "Eve Fabricated",
		"alice.fictitious", "bob.imaginary", "carol.invented", "dave.synthetic", "eve.fabricated"}
	for _, name := range realNames {
		if strings.Contains(output, name) {
			t.Errorf("output contains real name: %s", name)
		}
	}

	realIDs := []string{"UFAKE00001", "UFAKE00002", "UFAKE00003", "UFAKE00004", "UFAKE00005"}
	for _, id := range realIDs {
		if strings.Contains(output, id) {
			t.Errorf("output contains real user ID: %s", id)
		}
	}

	if !strings.Contains(output, "UANON") {
		t.Error("output should contain anonymous user IDs")
	}
}

func TestTransformUsersFile(t *testing.T) {
	m := NewUserMapper()
	if err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json")); err != nil {
		t.Fatalf("failed to load users: %v", err)
	}

	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "users.json")
	if err := TransformFile(m, filepath.Join(testDataDir, "users.json"), outPath); err != nil {
		t.Fatalf("TransformFile failed: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output: %v", err)
	}

	var users []map[string]any
	if err := json.Unmarshal(data, &users); err != nil {
		t.Fatalf("failed to parse output: %v", err)
	}

	if len(users) == 0 {
		t.Fatal("no users in output")
	}

	first := users[0]
	id, _ := first["id"].(string)
	if !strings.HasPrefix(id, "UANON") {
		t.Errorf("user id should be anonymized, got %s", id)
	}

	name, _ := first["name"].(string)
	if !strings.HasPrefix(name, "user") {
		t.Errorf("username should be anonymized, got %s", name)
	}

	realName, _ := first["real_name"].(string)
	if !strings.HasPrefix(realName, "User ") {
		t.Errorf("real_name should be anonymized, got %s", realName)
	}

	profile, _ := first["profile"].(map[string]any)
	if profile != nil {
		email, _ := profile["email"].(string)
		if email != "" && !strings.Contains(email, "example.com") {
			t.Errorf("email should be anonymized, got %s", email)
		}

		avatarHash, _ := profile["avatar_hash"].(string)
		if avatarHash != "anon000000" {
			t.Errorf("avatar_hash should be anonymized, got %s", avatarHash)
		}
	}
}

func TestTransformChannelsFile(t *testing.T) {
	m := NewUserMapper()
	if err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json")); err != nil {
		t.Fatalf("failed to load users: %v", err)
	}

	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "channels.json")
	if err := TransformFile(m, filepath.Join(testDataDir, "channels.json"), outPath); err != nil {
		t.Fatalf("TransformFile failed: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output: %v", err)
	}

	output := string(data)

	if !strings.Contains(output, `"general"`) {
		t.Error("channel names should be preserved")
	}
	if strings.Contains(output, "UGLMKBTJB") {
		t.Error("real user IDs should be anonymized in channels")
	}
	if !strings.Contains(output, "UANON") {
		t.Error("anonymous user IDs should appear in channels")
	}
}

func TestTransformIntegrationLogs(t *testing.T) {
	m := NewUserMapper()
	if err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json")); err != nil {
		t.Fatalf("failed to load users: %v", err)
	}

	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "integration_logs.json")
	if err := TransformIntegrationLogs(m, filepath.Join(testDataDir, "integration_logs.json"), outPath); err != nil {
		t.Fatalf("TransformIntegrationLogs failed: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output: %v", err)
	}

	output := string(data)

	if strings.Contains(output, "alice.fictitious") {
		t.Error("real usernames should be anonymized")
	}
	if !strings.Contains(output, `"slack"`) {
		t.Error("system entries with user_id: 0 should keep 'slack' username")
	}
}

func TestTransformFileURLsRedacted(t *testing.T) {
	m := NewUserMapper()
	if err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json")); err != nil {
		t.Fatalf("failed to load users: %v", err)
	}

	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "messages.json")
	if err := TransformFile(m, filepath.Join(testDataDir, "random/2024-01-15.json"), outPath); err != nil {
		t.Fatalf("TransformFile failed: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output: %v", err)
	}

	output := string(data)

	if strings.Contains(output, "files.slack.com") {
		t.Error("Slack file URLs should be redacted")
	}
	if strings.Contains(output, "xoxe-") {
		t.Error("Slack API tokens should be redacted")
	}
	if strings.Contains(output, "fictitious-corp.slack.com") {
		t.Error("workspace-specific permalinks should be redacted")
	}
}

func TestConsistencyAcrossFiles(t *testing.T) {
	m := NewUserMapper()
	if err := m.LoadUsersFile(filepath.Join(testDataDir, "users.json")); err != nil {
		t.Fatalf("failed to load users: %v", err)
	}

	outDir := t.TempDir()

	files := []struct{ in, out string }{
		{filepath.Join(testDataDir, "random/2024-01-15.json"), filepath.Join(outDir, "random.json")},
		{filepath.Join(testDataDir, "channels.json"), filepath.Join(outDir, "channels.json")},
	}

	for _, f := range files {
		if err := TransformFile(m, f.in, f.out); err != nil {
			t.Fatalf("TransformFile(%s) failed: %v", f.in, err)
		}
	}

	anonID := m.AnonID("UFAKE00001")

	for _, f := range files {
		data, _ := os.ReadFile(f.out)
		if !strings.Contains(string(data), anonID) {
			t.Errorf("file %s should contain consistent anon ID %s", f.out, anonID)
		}
	}
}
