package knowledge

import (
	"strings"
	"testing"
)

func load(t *testing.T) *Pack {
	t.Helper()
	p, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return p
}

func TestLoadSources(t *testing.T) {
	p := load(t)
	names := p.SourceNames()
	if len(names) != 5 {
		t.Fatalf("sources = %v, want attack, cve-playbooks, cwe, kb, wstg", names)
	}
	want := map[string]int{"attack": 600, "wstg": 100, "cwe": 900, "kb": 30, "cve-playbooks": 15}
	for _, name := range names {
		info, ok := p.SourceInfo(name)
		if !ok {
			t.Fatalf("SourceInfo(%q) missing", name)
		}
		if info.Entries < want[name] {
			t.Errorf("%s entries = %d, want at least %d", name, info.Entries, want[name])
		}
		if info.License == "" || info.SourceURL == "" || info.RetrievedAt == "" {
			t.Errorf("%s metadata incomplete: %+v", name, info)
		}
	}
}

func TestSearchExactIDEntries(t *testing.T) {
	p := load(t)
	cases := []struct {
		source, id, name string
	}{
		{"attack", "T1190", "Exploit Public-Facing Application"},
		{"wstg", "WSTG-ATHN-01", "Default Credentials"},
		{"cwe", "CWE-79", "Improper Neutralization of Input During Web Page Generation"},
	}
	for _, c := range cases {
		matches, _, err := p.Search(c.source, c.id, 1)
		if err != nil || len(matches) != 1 {
			t.Fatalf("%s %s not found: %v", c.source, c.id, err)
		}
		e := matches[0]
		if e.Name != c.name {
			t.Errorf("%s name = %q, want %q", c.id, e.Name, c.name)
		}
		if e.URL == "" {
			t.Errorf("%s has no url", c.id)
		}
	}
}

func TestSearchKeyword(t *testing.T) {
	p := load(t)
	matches, total, err := p.Search("wstg", "default credentials", 5)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total == 0 || len(matches) == 0 {
		t.Fatal("no matches for default credentials")
	}
	if matches[0].ID != "WSTG-ATHN-01" {
		t.Errorf("first match = %s, want WSTG-ATHN-01", matches[0].ID)
	}
}

func TestSearchExactIDWins(t *testing.T) {
	p := load(t)
	matches, total, err := p.Search("cwe", "cwe-79", 5)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total != 1 || len(matches) != 1 || matches[0].ID != "CWE-79" {
		t.Fatalf("matches=%v total=%d, want one CWE-79", matches, total)
	}
}

func TestSearchLimit(t *testing.T) {
	p := load(t)
	matches, total, err := p.Search("cwe", "data", 2)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("len(matches) = %d, want 2", len(matches))
	}
	if total <= 2 {
		t.Fatalf("total = %d, want more than the limit", total)
	}
	matches, _, err = p.Search("cwe", "data", 100)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(matches) > 20 {
		t.Fatalf("limit was not clamped: %d", len(matches))
	}
}

func TestSearchErrors(t *testing.T) {
	p := load(t)
	if _, _, err := p.Search("nope", "x", 5); err == nil || !strings.Contains(err.Error(), "unknown knowledge source") {
		t.Fatalf("unknown source error = %v", err)
	}
	if _, _, err := p.Search("attack", "  ", 5); err == nil || !strings.Contains(err.Error(), "query is required") {
		t.Fatalf("empty query error = %v", err)
	}
}

func TestEveryEntryHasNameAndURL(t *testing.T) {
	p := load(t)
	for _, name := range p.SourceNames() {
		for _, e := range p.sources[name].entries {
			if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Name) == "" {
				t.Fatalf("%s has an entry without id or name: %+v", name, e)
			}
			// Doctrine KB entries are not required to carry a reference URL.
			if name != "kb" && strings.TrimSpace(e.URL) == "" {
				t.Fatalf("%s %s has no url", name, e.ID)
			}
		}
	}
}

func TestSearchRanksIDPrefixHigher(t *testing.T) {
	p, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Construct a small pack where one entry's ID has prefix "t105" and another
	// only mentions "t105" in its description, with an alphabetically earlier ID.
	// Without the lowerQuery fix, both get score 1 and "A000" sorts first.
	custom := &Pack{
		sources: map[string]*source{
			"attack": {
				entries: []Entry{
					{ID: "A000", Name: "Unrelated Alpha", Description: "mentions t105 in text"},
					{ID: "T1059", Name: "Command and Scripting Interpreter", Description: "shell execution"},
				},
				byID: map[string]int{"A000": 0, "T1059": 1},
			},
		},
		names: []string{"attack"},
	}
	_ = p
	got, total, err := custom.Search("attack", "T105", 5)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total != 2 || len(got) != 2 {
		t.Fatalf("got %d (total %d), want 2", len(got), total)
	}
	if got[0].ID != "T1059" {
		t.Fatalf("first match = %s, want T1059 ranked ahead of description-only match A000", got[0].ID)
	}
}

func TestKBSourceSearchable(t *testing.T) {
	p := load(t)
	matches, _, err := p.Search("kb", "kb010", 1)
	if err != nil || len(matches) != 1 || matches[0].ID != "kb010" {
		t.Fatalf("kb010 lookup = %v, %v", matches, err)
	}
	matches, total, err := p.Search("kb", "log4shell", 5)
	if err != nil || total == 0 || len(matches) == 0 {
		t.Fatalf("log4shell kb search = %v total=%d err=%v", matches, total, err)
	}
	found := false
	for _, m := range matches {
		if m.ID == "kb010" {
			found = true
		}
	}
	if !found {
		t.Fatalf("log4shell search did not return kb010: %v", matches)
	}
}

func TestPlaybookLookupByIDAndKeyword(t *testing.T) {
	p := load(t)
	if pb := p.PlaybookByID("log4shell"); pb == nil || len(pb.BenignProbes) == 0 || len(pb.CVEs) == 0 {
		t.Fatalf("log4shell playbook = %+v", pb)
	}
	matches, total := p.SearchPlaybooks("CVE-2021-44228", 5)
	if total == 0 || len(matches) == 0 || matches[0].ID != "log4shell" {
		t.Fatalf("CVE search = %v total=%d", matches, total)
	}
	matches, _ = p.SearchPlaybooks("react2shell", 5)
	if len(matches) == 0 || matches[0].ID != "react2shell" {
		t.Fatalf("react2shell search = %v", matches)
	}
	if got, _ := p.SearchPlaybooks("", 5); got != nil {
		t.Fatalf("empty query returned %v", got)
	}
}

func TestMatchPlaybooks(t *testing.T) {
	p := load(t)
	ids := func(ms []PlaybookMatch) map[string]bool {
		out := map[string]bool{}
		for _, m := range ms {
			out[m.Playbook.ID] = true
		}
		return out
	}
	// PHP 8.2.30 is below the 8.2.35 fix: both PHP families match.
	got := ids(p.MatchPlaybooks("php-fpm", "8.2.30"))
	if !got["php2shell-rawkey"] || !got["php2shell-session"] {
		t.Errorf("php 8.2.30 matches = %v", got)
	}
	// Fixed release no longer matches.
	if got := ids(p.MatchPlaybooks("PHP", "8.2.35")); got["php2shell-rawkey"] || got["php2shell-session"] {
		t.Errorf("php 8.2.35 should be fixed: %v", got)
	}
	// EOL 8.1.x affected.
	if got := ids(p.MatchPlaybooks("php", "8.1.99")); !got["php2shell-rawkey"] {
		t.Errorf("php 8.1.99 should match: %v", got)
	}
	// Next.js 15.x inside affectedWindows 13.3.0-16.0.6.
	if got := ids(p.MatchPlaybooks("next.js", "15.2.1")); !got["react2shell"] {
		t.Errorf("next.js 15.2.1 should match react2shell: %v", got)
	}
	// Next.js 16.0.7 fixed (outside the window; 16.0.7 not affected by 19.x windows).
	if got := ids(p.MatchPlaybooks("next.js", "16.0.7")); got["react2shell"] {
		t.Errorf("next.js 16.0.7 should not match react2shell: %v", got)
	}
	// React-server-dom 19.1.1 inside window; 19.1.2 fixed.
	if got := ids(p.MatchPlaybooks("react-server-dom-webpack", "19.1.1")); !got["react2shell"] {
		t.Errorf("react-server-dom 19.1.1 should match: %v", got)
	}
	if got := ids(p.MatchPlaybooks("react-server-dom-webpack", "19.1.2")); got["react2shell"] {
		t.Errorf("react-server-dom 19.1.2 should not match: %v", got)
	}
	// Unknown product, empty or unparsable versions never match.
	if got := ids(p.MatchPlaybooks("nginx", "1.24.0")); len(got) != 0 {
		t.Errorf("nginx matched: %v", got)
	}
	if got := p.MatchPlaybooks("php", ""); len(got) != 0 {
		t.Errorf("empty version matched: %v", got)
	}
	if got := p.MatchPlaybooks("php", "not-a-version"); len(got) != 0 {
		t.Errorf("garbage version matched: %v", got)
	}
}
