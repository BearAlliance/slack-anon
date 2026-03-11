package anonymize

import (
	"encoding/json"
	"fmt"
	"os"
)

// UserMapper maintains a consistent mapping from real Slack user IDs to anonymous IDs and names.
type UserMapper struct {
	idMap    map[string]string // real user ID -> anonymous user ID
	nameMap  map[string]string // real user ID -> anonymous display name
	counter  int
	Minimize bool // when true, drop fields that are redundant or non-essential for readability
}

// NewUserMapper returns a new, empty UserMapper.
func NewUserMapper() *UserMapper {
	return &UserMapper{
		idMap:   make(map[string]string),
		nameMap: make(map[string]string),
	}
}

// Add registers a real user ID and returns its anonymous ID.
// If the ID is already registered, it returns the existing anonymous ID.
func (m *UserMapper) Add(realID string) string {
	if anonID, ok := m.idMap[realID]; ok {
		return anonID
	}
	m.counter++
	anonID := fmt.Sprintf("UANON%05d", m.counter)
	anonName := fmt.Sprintf("User %d", m.counter)
	m.idMap[realID] = anonID
	m.nameMap[realID] = anonName
	return anonID
}

// AnonID returns the anonymous user ID for a real user ID, registering it if needed.
func (m *UserMapper) AnonID(realID string) string {
	return m.Add(realID)
}

// AnonName returns the anonymous display name for a real user ID.
func (m *UserMapper) AnonName(realID string) string {
	m.Add(realID) // ensure registered
	return m.nameMap[realID]
}

// AnonUsername returns a lowercase username like "user1".
func (m *UserMapper) AnonUsername(realID string) string {
	m.Add(realID)
	return fmt.Sprintf("user%d", m.counterFor(realID))
}

// AnonEmail returns an anonymous email for a real user ID.
func (m *UserMapper) AnonEmail(realID string) string {
	m.Add(realID)
	return fmt.Sprintf("user%d@example.com", m.counterFor(realID))
}

func (m *UserMapper) counterFor(realID string) int {
	anonID := m.idMap[realID]
	var n int
	if _, err := fmt.Sscanf(anonID, "UANON%d", &n); err != nil {
		return 0
	}
	return n
}

// LoadUsersFile reads a users.json file and pre-registers all user IDs.
// This ensures deterministic ordering based on the canonical user list.
func (m *UserMapper) LoadUsersFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading users file: %w", err)
	}

	var users []map[string]any
	if err := json.Unmarshal(data, &users); err != nil {
		return fmt.Errorf("parsing users file: %w", err)
	}

	for _, u := range users {
		if id, ok := u["id"].(string); ok {
			m.Add(id)
		}
	}
	return nil
}
