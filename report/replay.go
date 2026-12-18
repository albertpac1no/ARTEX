// Replay-script generator.
//
// Ported from Cerberos apps/worker/src/cerberos/report/replay-generator.ts
// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// Produces a standalone bash script that reproduces the bound HTTP traffic of
// one finding against the customer's environment. Secrets are redacted by
// default (include_secrets=false) and destructive steps (DELETE, or bindings
// annotated "destructive") are omitted.
package report

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ReplayInput is one bound traffic snapshot with its (optionally redacted)
// request body.
type ReplayInput struct {
	Binding   db.FindingTrafficBinding
	ReqBody   []byte
	RespCode  int
	Truncated bool
}

// ReplayOptions tunes the generator. Zero value = redact secrets, skip
// destructive steps.
type ReplayOptions struct {
	IncludeSecrets bool
	// IncludeDestructive includes DELETE requests / bindings noted destructive.
	IncludeDestructive bool
	MaxSteps           int
}

// ReplayStep is one emitted curl step.
type ReplayStep struct {
	BindingID int64
	Role      string
	Method    string
	URL       string
	Note      string
	Redacted  bool
}

// ReplayResult is the generated script plus its metadata.
type ReplayResult struct {
	Script   string       `json:"-"`
	Steps    []ReplayStep `json:"steps"`
	Skipped  int          `json:"skipped_destructive"`
	Redacted int          `json:"redacted"`
}

var (
	replaySecretHeaderRe = regexp.MustCompile(`(?im)^(authorization|cookie|set-cookie|x-api-key|x-auth-token|proxy-authorization)\s*:\s*(.+)$`)
	replayQuerySecretRe  = regexp.MustCompile(`(?i)([?&](?:token|access_token|auth|key|api_key|apikey|secret|password|passwd|pwd|session|sessionid|sid|jwt|code|signature|sig)=)[^&#\s]*`)
	replayJSONSecretRe   = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|apiKey|authorization|session|cookie)"\s*:\s*")([^"]*)(")`)
	replayBearerRe       = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	replayTokenLikeRe    = regexp.MustCompile(`\b(?:sk|pk|ghp|gho|glpat|xoxb|xoxp|AKIA)[_-]?[A-Za-z0-9_-]{10,}\b`)
	replayDestructiveRe  = regexp.MustCompile(`(?i)\b(destructive|irreversible|delete[- ]?account|drop[- ]?table)\b`)
)

// RedactReplaySecrets replaces credential-looking values in a request line,
// header block or body with placeholders. It never touches non-secret text.
func RedactReplaySecrets(s string) (string, bool) {
	changed := false
	sub := func(re *regexp.Regexp, in string, fn func(string) string) string {
		return re.ReplaceAllStringFunc(in, func(m string) string {
			out := fn(m)
			if out != m {
				changed = true
			}
			return out
		})
	}
	out := sub(replaySecretHeaderRe, s, func(m string) string {
		i := strings.Index(m, ":")
		val := strings.TrimSpace(m[i+1:])
		if val == "" || val == "REDACTED" {
			return m
		}
		return m[:i+1] + " REDACTED"
	})
	out = sub(replayQuerySecretRe, out, func(m string) string {
		i := strings.Index(m, "=")
		if strings.TrimSpace(m[i+1:]) == "REDACTED" {
			return m
		}
		return m[:i+1] + "REDACTED"
	})
	out = sub(replayJSONSecretRe, out, func(m string) string {
		sub2 := replayJSONSecretRe.FindStringSubmatch(m)
		if len(sub2) != 4 || sub2[2] == "" || sub2[2] == "REDACTED" {
			return m
		}
		return sub2[1] + "REDACTED" + sub2[3]
	})
	out = sub(replayBearerRe, out, func(m string) string {
		if strings.HasSuffix(m, "REDACTED") {
			return m
		}
		sp := strings.IndexAny(m, " \t")
		return m[:sp+1] + "REDACTED"
	})
	out = sub(replayTokenLikeRe, out, func(m string) string { return "REDACTED" })
	return out, changed
}

func replayShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeReplayForComment(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return strings.TrimSpace(s)
}

func replayDestructive(in ReplayInput) bool {
	if strings.EqualFold(strings.TrimSpace(in.Binding.Snapshot.Method), "DELETE") {
		return true
	}
	if replayDestructiveRe.MatchString(in.Binding.Snapshot.URL) || replayDestructiveRe.MatchString(in.Binding.Note) {
		return true
	}
	return false
}

// GenerateReplayScript renders replay.sh from a finding and its bound
// traffic snapshots. Every step prints a banner, runs curl against the
// recorded URL and reports the HTTP status. No state is modified unless the
// recorded request itself does that (and so destructive steps are opt-in).
func GenerateReplayScript(f *db.DBFinding, inputs []ReplayInput, now time.Time, opts ReplayOptions) ReplayResult {
	maxSteps := opts.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 25
	}
	res := ReplayResult{Steps: []ReplayStep{}}
	var b strings.Builder
	title := nz(f.Name, nz(f.VulnClass, "Uncategorized"))
	fmt.Fprintf(&b, "#!/usr/bin/env bash\n")
	fmt.Fprintf(&b, "# ARTEX replay script (ported from Cerberos replay-generator) — auto-generated\n")
	fmt.Fprintf(&b, "# Generated: %s\n", now.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "# Finding:   #%d [%s] %s\n", f.ID, strings.ToUpper(nz(f.Severity, "unrated")), sanitizeReplayForComment(title))
	fmt.Fprintf(&b, "# Vuln class: %s\n", sanitizeReplayForComment(f.VulnClass))
	fmt.Fprintf(&b, "#\n# Each step prints a banner, runs the recorded request with curl and reports\n")
	fmt.Fprintf(&b, "# the HTTP status. Secrets are %s and destructive steps were %s.\n",
		map[bool]string{true: "NOT redacted (include_secrets=true)", false: "redacted (placeholders: REDACTED)"}[opts.IncludeSecrets],
		map[bool]string{true: "kept", false: "omitted"}[opts.IncludeDestructive])
	b.WriteString("#\nset -u\n\n")
	b.WriteString("step() {\n  echo\n  echo \"=== $1 ===\"\n}\n\n")
	b.WriteString("note() {\n  echo \"  -> $1\"\n}\n\n")

	step := 0
	emitted := 0
	for _, in := range inputs {
		if emitted >= maxSteps {
			res.Skipped++
			continue
		}
		if replayDestructive(in) && !opts.IncludeDestructive {
			res.Skipped++
			continue
		}
		snap := in.Binding.Snapshot
		method := strings.ToUpper(strings.TrimSpace(snap.Method))
		if method == "" {
			method = "GET"
		}
		rawURL := snap.URL
		body := string(in.ReqBody)
		if !opts.IncludeSecrets {
			if r, ok := RedactReplaySecrets(rawURL); ok {
				rawURL = r
				res.Redacted++
			}
			if len(in.ReqBody) > 0 {
				rb, changed := RedactReplaySecrets(body)
				if changed {
					res.Redacted++
				}
				body = rb
			}
		}
		step++
		label := fmt.Sprintf("%d. [%s] %s %s", step, nz(in.Binding.Role, "supporting"), method, sanitizeReplayForComment(rawURL))
		if in.Binding.Note != "" {
			label += " — " + sanitizeReplayForComment(in.Binding.Note)
		}
		fmt.Fprintf(&b, "step %s\n", replayShellQuote(label))
		if in.Binding.Note != "" {
			fmt.Fprintf(&b, "note %s\n", replayShellQuote("finding: "+sanitizeReplayForComment(in.Binding.Note)))
		}
		fmt.Fprintf(&b, "curl -sS --max-time 15 -o /dev/null -w \"  -> HTTP %%{http_code}\\n\" -X %s", method)
		if ct := strings.TrimSpace(snap.ContentType); ct != "" && len(in.ReqBody) > 0 {
			fmt.Fprintf(&b, " -H %s", replayShellQuote("Content-Type: "+sanitizeReplayForComment(ct)))
		}
		if len(in.ReqBody) > 0 && method != "GET" && method != "HEAD" {
			b.WriteString(" --data-binary @- ")
			b.WriteString(replayShellQuote(rawURL))
			b.WriteString(" <<'ARTEX_REPLAY_BODY'\n")
			if !strings.HasSuffix(body, "\n") {
				body += "\n"
			}
			b.WriteString(body)
			b.WriteString("ARTEX_REPLAY_BODY\n")
		} else {
			b.WriteString(" ")
			b.WriteString(replayShellQuote(rawURL))
			b.WriteString("\n")
		}
		if snap.Status > 0 {
			fmt.Fprintf(&b, "note %s\n", replayShellQuote(fmt.Sprintf("recorded response status: %d", snap.Status)))
		}
		b.WriteString("\n")
		res.Steps = append(res.Steps, ReplayStep{
			BindingID: in.Binding.ID, Role: in.Binding.Role, Method: method, URL: rawURL, Note: in.Binding.Note,
		})
		emitted++
	}
	if emitted == 0 {
		b.WriteString("# No bound HTTP traffic steps were emitted (no bindings, or only destructive ones omitted).\n")
		b.WriteString("echo \"No replayable HTTP traffic bindings recorded for this finding.\"\n")
	}
	b.WriteString("echo\necho \"=== replay complete ===\"\n")
	res.Script = b.String()
	return res
}
