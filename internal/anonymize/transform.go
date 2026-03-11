package anonymize

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var userMentionRe = regexp.MustCompile(`<@(U[A-Z0-9]+)>`)

const placeholderAvatar = "https://example.com/avatar.png"
const placeholderURL = "https://example.com/redacted"

// TransformFile reads a JSON file, anonymizes it, and writes to outPath.
func TransformFile(m *UserMapper, inPath, outPath string) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", inPath, err)
	}

	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("parsing %s: %w", inPath, err)
	}

	result := transformValue(m, v, contextNone)

	out, err := json.MarshalIndent(result, "", "    ")
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", inPath, err)
	}

	if err := os.WriteFile(outPath, append(out, '\n'), 0644); err != nil {
		return fmt.Errorf("writing %s: %w", outPath, err)
	}
	return nil
}

type fieldContext int

const (
	contextNone        fieldContext = iota
	contextUserObject               // inside a user object from users.json (has "id" + "profile")
	contextUserProfile              // inside a user_profile or profile sub-object
	contextFileObject               // inside a files[] entry
)

func transformValue(m *UserMapper, v any, ctx fieldContext) any {
	switch val := v.(type) {
	case map[string]any:
		return transformMap(m, val, ctx)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = transformValue(m, item, ctx)
		}
		return out
	default:
		return v
	}
}

func transformMap(m *UserMapper, obj map[string]any, ctx fieldContext) map[string]any {
	detectedCtx := detectContext(obj, ctx)

	// For message objects, get the user ID first so user_profile can use it
	var msgUserID string
	if detectedCtx == contextNone {
		if uid, ok := obj["user"].(string); ok && isUserID(uid) {
			msgUserID = uid
		}
	}

	// For user objects from users.json, get the id
	var userObjID string
	if detectedCtx == contextUserObject {
		if uid, ok := obj["id"].(string); ok && isUserID(uid) {
			userObjID = uid
		}
	}

	result := make(map[string]any, len(obj))
	for k, v := range obj {
		if m.Minimize && isMinimizedField(k, detectedCtx) {
			continue
		}
		result[k] = transformFieldInMap(m, k, v, detectedCtx, msgUserID, userObjID)
	}
	return result
}

// isMinimizedField reports whether a field should be dropped when --minimize is set.
func isMinimizedField(key string, ctx fieldContext) bool {
	switch ctx {
	case contextUserProfile:
		switch key {
		case "avatar_hash", "is_restricted", "is_ultra_restricted", "team":
			return true
		}
		// drop image_* URL fields
		if isImageKey(key) {
			return true
		}
	default:
		switch key {
		case "client_msg_id", "team", "user_team", "source_team",
			"blocks", "reply_users", "reply_users_count", "latest_reply",
			"is_locked", "subscribed":
			return true
		}
	}
	return false
}

func detectContext(obj map[string]any, parentCtx fieldContext) fieldContext {
	if parentCtx == contextUserProfile || parentCtx == contextFileObject {
		return parentCtx
	}

	// Detect user object (from users.json): has "id" and "profile" keys
	if _, hasID := obj["id"]; hasID {
		if _, hasProfile := obj["profile"]; hasProfile {
			return contextUserObject
		}
	}

	return parentCtx
}

func transformFieldInMap(m *UserMapper, key string, val any, ctx fieldContext, msgUserID, userObjID string) any {
	// Handle user ID fields
	switch key {
	case "user", "creator", "parent_user_id", "owner":
		if s, ok := val.(string); ok && isUserID(s) {
			return m.AnonID(s)
		}
		return val
	case "user_id":
		if s, ok := val.(string); ok && isUserID(s) {
			return m.AnonID(s)
		}
		return val // integration_logs can have user_id: 0
	case "id":
		if ctx == contextUserObject {
			if s, ok := val.(string); ok && isUserID(s) {
				return m.AnonID(s)
			}
		}
		return val
	case "name":
		if ctx == contextUserObject {
			if _, ok := val.(string); ok {
				if userObjID != "" {
					return m.AnonUsername(userObjID)
				}
				return "anonymous"
			}
		}
		return val
	case "real_name":
		if ctx == contextUserObject {
			if _, ok := val.(string); ok {
				if userObjID != "" {
					return m.AnonName(userObjID)
				}
				return "Anonymous"
			}
		}
		return val
	case "members", "reply_users":
		if arr, ok := val.([]any); ok {
			return transformUserIDArray(m, arr)
		}
		return val
	case "user_profile":
		if obj, ok := val.(map[string]any); ok {
			return transformProfileWithUser(m, obj, msgUserID)
		}
		return val
	case "profile":
		if ctx == contextUserObject {
			if obj, ok := val.(map[string]any); ok {
				return transformProfileWithUser(m, obj, userObjID)
			}
		}
		return val
	case "files":
		if arr, ok := val.([]any); ok {
			out := make([]any, len(arr))
			for i, item := range arr {
				if obj, ok := item.(map[string]any); ok {
					out[i] = transformMap(m, obj, contextFileObject)
				} else {
					out[i] = item
				}
			}
			return out
		}
		return val
	case "text":
		if s, ok := val.(string); ok {
			return replaceUserMentions(m, s)
		}
		return val
	case "reactions":
		if arr, ok := val.([]any); ok {
			return transformReactions(m, arr)
		}
		return val
	case "replies":
		if arr, ok := val.([]any); ok {
			return transformReplies(m, arr)
		}
		return val
	case "pins":
		if arr, ok := val.([]any); ok {
			return transformPins(m, arr)
		}
		return val
	case "blocks", "elements":
		return transformValue(m, val, ctx)
	}

	// Handle profile fields when inside a profile context
	if ctx == contextUserProfile {
		return transformProfileField(m, key, val, "")
	}

	// Handle file object fields
	if ctx == contextFileObject {
		return transformFileField(m, key, val)
	}

	// Recurse into nested objects/arrays
	return transformValue(m, val, contextNone)
}

// transformProfileWithUser transforms a profile/user_profile object,
// using the parent's user ID for consistent anonymous names.
func transformProfileWithUser(m *UserMapper, obj map[string]any, userID string) map[string]any {
	result := make(map[string]any, len(obj))
	for k, v := range obj {
		if m.Minimize && isMinimizedField(k, contextUserProfile) {
			continue
		}
		result[k] = transformProfileField(m, k, v, userID)
	}
	return result
}

func transformProfileField(m *UserMapper, key string, val any, userID string) any {
	switch key {
	case "real_name", "real_name_normalized":
		if _, ok := val.(string); ok {
			if userID != "" {
				return m.AnonName(userID)
			}
			return "Anonymous"
		}
	case "first_name":
		if _, ok := val.(string); ok {
			if userID != "" {
				return m.AnonName(userID)
			}
			return "Anonymous"
		}
	case "last_name":
		if _, ok := val.(string); ok {
			return ""
		}
	case "display_name", "display_name_normalized":
		if _, ok := val.(string); ok {
			return ""
		}
	case "name":
		if _, ok := val.(string); ok {
			if userID != "" {
				return m.AnonUsername(userID)
			}
			return "anonymous"
		}
	case "email":
		if _, ok := val.(string); ok {
			if userID != "" {
				return m.AnonEmail(userID)
			}
			return "anonymous@example.com"
		}
	case "phone", "skype", "title":
		if _, ok := val.(string); ok {
			return ""
		}
	case "avatar_hash":
		return "anon000000"
	case "team":
		return val
	case "status_text", "status_emoji", "status_emoji_display_info", "status_expiration":
		return val
	case "is_restricted", "is_ultra_restricted":
		return val
	case "fields":
		return val
	case "status_text_canonical":
		return val
	}

	// Replace image URLs
	if s, ok := val.(string); ok {
		if isImageKey(key) {
			_ = s
			return placeholderAvatar
		}
	}

	return val
}

func transformFileField(m *UserMapper, key string, val any) any {
	switch key {
	case "user":
		if s, ok := val.(string); ok && isUserID(s) {
			return m.AnonID(s)
		}
	case "username":
		if _, ok := val.(string); ok {
			return ""
		}
	case "url_private", "url_private_download", "permalink", "permalink_public":
		if _, ok := val.(string); ok {
			return placeholderURL
		}
	case "thumb_tiny":
		// base64 thumbnail data, redact it
		if _, ok := val.(string); ok {
			return ""
		}
	}

	// Replace thumb URLs
	if s, ok := val.(string); ok {
		if strings.HasPrefix(key, "thumb_") && strings.Contains(s, "://") {
			return placeholderURL
		}
	}

	return val
}

func transformUserIDArray(m *UserMapper, arr []any) []any {
	out := make([]any, len(arr))
	for i, item := range arr {
		if s, ok := item.(string); ok && isUserID(s) {
			out[i] = m.AnonID(s)
		} else {
			out[i] = item
		}
	}
	return out
}

func transformReactions(m *UserMapper, reactions []any) []any {
	out := make([]any, len(reactions))
	for i, r := range reactions {
		if obj, ok := r.(map[string]any); ok {
			newObj := make(map[string]any, len(obj))
			for k, v := range obj {
				if k == "users" {
					if m.Minimize {
						continue
					}
					if arr, ok := v.([]any); ok {
						newObj[k] = transformUserIDArray(m, arr)
					} else {
						newObj[k] = v
					}
				} else {
					newObj[k] = v
				}
			}
			out[i] = newObj
		} else {
			out[i] = r
		}
	}
	return out
}

func transformReplies(m *UserMapper, replies []any) []any {
	out := make([]any, len(replies))
	for i, r := range replies {
		if obj, ok := r.(map[string]any); ok {
			newObj := make(map[string]any, len(obj))
			for k, v := range obj {
				if k == "user" {
					if s, ok := v.(string); ok && isUserID(s) {
						newObj[k] = m.AnonID(s)
					} else {
						newObj[k] = v
					}
				} else {
					newObj[k] = v
				}
			}
			out[i] = newObj
		} else {
			out[i] = r
		}
	}
	return out
}

func transformPins(m *UserMapper, pins []any) []any {
	out := make([]any, len(pins))
	for i, p := range pins {
		if obj, ok := p.(map[string]any); ok {
			newObj := make(map[string]any, len(obj))
			for k, v := range obj {
				if k == "user" || k == "owner" {
					if s, ok := v.(string); ok && isUserID(s) {
						newObj[k] = m.AnonID(s)
					} else {
						newObj[k] = v
					}
				} else {
					newObj[k] = v
				}
			}
			out[i] = newObj
		} else {
			out[i] = p
		}
	}
	return out
}

func replaceUserMentions(m *UserMapper, text string) string {
	return userMentionRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := userMentionRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		return "<@" + m.AnonID(sub[1]) + ">"
	})
}

func isUserID(s string) bool {
	if len(s) < 2 {
		return false
	}
	return s[0] == 'U' && isAlphanumUpper(s[1:])
}

func isAlphanumUpper(s string) bool {
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isImageKey(key string) bool {
	return strings.HasPrefix(key, "image_") || key == "image_original"
}

// TransformIntegrationLogs handles integration_logs.json specifically,
// since user_name needs to be mapped using the sibling user_id field.
func TransformIntegrationLogs(m *UserMapper, inPath, outPath string) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", inPath, err)
	}

	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()

	var entries []any
	if err := dec.Decode(&entries); err != nil {
		return fmt.Errorf("parsing %s: %w", inPath, err)
	}

	for i, entry := range entries {
		if obj, ok := entry.(map[string]any); ok {
			entries[i] = transformIntegrationLogEntry(m, obj)
		}
	}

	out, err := json.MarshalIndent(entries, "", "    ")
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", inPath, err)
	}

	return os.WriteFile(outPath, append(out, '\n'), 0644)
}

func transformIntegrationLogEntry(m *UserMapper, obj map[string]any) map[string]any {
	result := make(map[string]any, len(obj))

	var userID string
	if uid, ok := obj["user_id"].(string); ok && isUserID(uid) {
		userID = uid
	}

	for k, v := range obj {
		switch k {
		case "user_id":
			if userID != "" {
				result[k] = m.AnonID(userID)
			} else {
				result[k] = v
			}
		case "user_name":
			if userID != "" {
				result[k] = m.AnonUsername(userID)
			} else {
				result[k] = v
			}
		default:
			result[k] = v
		}
	}
	return result
}
