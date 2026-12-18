package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
)

// ActionPolicy is the typed destructive-action policy overlay the guard checks
// as defense-in-depth (the planner/worker also see the full policy through the
// prompt constraint block and the action_policy tool). The zero value disables
// every check, so tasks without a policy behave exactly as before.
type ActionPolicy struct {
	ForbidDeleteOperations bool
}

type actionPolicyKey struct{}

// WithActionPolicy attaches the typed policy to a run context. The guard's
// PreToolUse hook reads it.
func WithActionPolicy(ctx context.Context, p ActionPolicy) context.Context {
	return context.WithValue(ctx, actionPolicyKey{}, p)
}

// ActionPolicyFromContext returns the policy attached to ctx, if any.
func ActionPolicyFromContext(ctx context.Context) (ActionPolicy, bool) {
	p, ok := ctx.Value(actionPolicyKey{}).(ActionPolicy)
	return p, ok
}

var (
	reRMDelete    = regexp.MustCompile("(?i)(^|[;&|(`\\s])rm\\s+(-[a-z]+\\s+)*-[a-z]*[rf]")
	reRMLongFlag  = regexp.MustCompile("(?i)(^|[;&|(`\\s])rm\\s+.*(--recursive|--force)")
	reFindDelete  = regexp.MustCompile(`(?i)\bfind\b[^;&|]*-delete\b`)
	reDropSQL     = regexp.MustCompile(`(?i)\bdrop\s+(table|database|schema|index|view)\b`)
	reDeleteFrom  = regexp.MustCompile(`(?i)\bdelete\s+from\b`)
	reTruncateSQL = regexp.MustCompile(`(?i)\btruncate\s+(table\s+)?[a-z_"]`)
	reShred       = regexp.MustCompile("(?i)(^|[;&|(`\\s])shred\\s")
	reMkfs        = regexp.MustCompile("(?i)(^|[;&|(`\\s])mkfs(\\.|\\s)")
	reDDDevice    = regexp.MustCompile("(?i)(^|[;&|(`\\s])dd\\s+[^;&|]*of=/dev/")
	reMongoDrop   = regexp.MustCompile(`(?i)\b(dropDatabase|deleteMany|remove)\s*\(`)
)

// DestructiveCall reports whether a tool call performs a destructive operation
// that forbid_delete_operations should flag, with a short human description.
// Conservative on purpose: only clear patterns (rm -r/-f, SQL DROP/DELETE/
// TRUNCATE, find -delete, HTTP DELETE). PATCH/PUT with delete semantics are not
// guessed.
func DestructiveCall(tool string, input []byte) (string, bool) {
	command := ""
	switch tool {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &in)
		command = in.Command
	case "shell_send":
		var in struct {
			Text  string `json:"text"`
			Paste string `json:"paste"`
		}
		_ = json.Unmarshal(input, &in)
		command = in.Text
		if command == "" {
			command = in.Paste
		}
	default:
		// Custom HTTP/command tools carry method/command/body JSON fields.
		var in map[string]any
		if json.Unmarshal(input, &in) == nil {
			if m, ok := in["method"].(string); ok && strings.EqualFold(strings.TrimSpace(m), "DELETE") {
				url, _ := in["url"].(string)
				if url == "" {
					url, _ = in["path"].(string)
				}
				return "HTTP DELETE " + strings.TrimSpace(url), true
			}
			if c, ok := in["command"].(string); ok {
				command = c
			}
			if b, ok := in["body"].(string); ok && strings.TrimSpace(b) != "" {
				if what, bad := destructiveText(b); bad {
					return what, true
				}
			}
		}
	}
	if command != "" {
		if what, bad := destructiveText(command); bad {
			return what, true
		}
	}
	return "", false
}

func destructiveText(s string) (string, bool) {
	switch {
	case reRMDelete.MatchString(s), reRMLongFlag.MatchString(s):
		return "recursive/forced rm", true
	case reFindDelete.MatchString(s):
		return "find -delete", true
	case reDropSQL.MatchString(s):
		return "SQL DROP", true
	case reDeleteFrom.MatchString(s):
		return "SQL DELETE FROM", true
	case reTruncateSQL.MatchString(s):
		return "SQL TRUNCATE", true
	case reShred.MatchString(s):
		return "shred", true
	case reMkfs.MatchString(s):
		return "mkfs", true
	case reDDDevice.MatchString(s):
		return "dd to block device", true
	case reMongoDrop.MatchString(s):
		return "database deleteMany/remove/dropDatabase", true
	}
	return "", false
}
