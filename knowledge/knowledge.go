// Package knowledge embeds a small, attributed security taxonomy pack used by
// the planner and worker tools. The pack is generated from the official sources
// by scripts/knowledge/build.py; it is not a training corpus and contains no
// scraped lab material.
package knowledge

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed data/attack.json data/wstg.json data/cwe.json data/kb.json data/cve-playbooks.json
var dataFS embed.FS

// Entry is one taxonomy record. Descriptions are capped by the build script;
// Truncated marks that the full text is at URL.
type Entry struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    []string `json:"category,omitempty"`
	Status      string   `json:"status,omitempty"`
	Description string   `json:"description,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	URL         string   `json:"url,omitempty"`
	// Tags holds extra search keywords (Cerberos KB `matches`).
	Tags []string `json:"tags,omitempty"`
	// References lists canonical source URLs for doctrine entries.
	References []string `json:"references,omitempty"`
}

// PlaybookProbe is one fingerprint or benign confirmation request shape in a
// CVE playbook. Data-only: the tool never performs I/O.
type PlaybookProbe struct {
	Description    string `json:"description"`
	Request        string `json:"request"`
	PositiveSignal string `json:"positive_signal"`
}

// VersionWindow is an inclusive affected version range.
type VersionWindow struct {
	MinInclusive string `json:"min_inclusive"`
	MaxInclusive string `json:"max_inclusive"`
}

// VersionRange describes the affected/fixed windows of a playbook.
type VersionRange struct {
	FixedIn         []string        `json:"fixed_in,omitempty"`
	EolMax          *EolMax         `json:"eol_max,omitempty"`
	AffectedMinors  []string        `json:"affected_minors,omitempty"`
	AffectedWindows []VersionWindow `json:"affected_windows,omitempty"`
}

// EolMax is the highest end-of-life major.minor that is still affected.
type EolMax struct {
	Major int `json:"major"`
	Minor int `json:"minor"`
}

// CVEPlaybook is one deterministic version-to-CVE entry ported from the
// Cerberos playbook registry (Copyright (C) 2025 Keygraph, Inc., AGPL-3.0).
type CVEPlaybook struct {
	ID                string          `json:"id"`
	CVEs              []string        `json:"cves"`
	Title             string          `json:"title"`
	VulnType          string          `json:"vuln_type"`
	Severity          string          `json:"severity"`
	ProductMatchers   []string        `json:"product_matchers"`
	VersionRange      VersionRange    `json:"version_range"`
	FingerprintProbes []PlaybookProbe `json:"fingerprint_probes"`
	BenignProbes      []PlaybookProbe `json:"benign_probes"`
	ExploitHints      []string        `json:"exploit_hints"`
	References        []string        `json:"references"`
	CVEFamily         string          `json:"cve_family,omitempty"`
}

// SourceInfo describes one embedded source. The data files keep their own
// licenses; see knowledge/NOTICE and knowledge/licenses.
type SourceInfo struct {
	Source      string `json:"source"`
	Title       string `json:"title"`
	License     string `json:"license"`
	LicenseURL  string `json:"license_url"`
	SourceURL   string `json:"source_url"`
	RetrievedAt string `json:"retrieved_at"`
	Entries     int    `json:"entries"`
}

type source struct {
	info    SourceInfo
	entries []Entry
	byID    map[string]int
}

// Pack is the loaded knowledge pack.
type Pack struct {
	sources   map[string]*source
	names     []string
	playbooks []CVEPlaybook
}

var (
	defaultOnce sync.Once
	defaultPack *Pack
	defaultErr  error
)

// Default returns the embedded pack, loading it once. A malformed embedded pack
// is a build error, not a runtime condition; the error is returned so a caller
// can fail at startup.
func Default() (*Pack, error) {
	defaultOnce.Do(func() { defaultPack, defaultErr = Load() })
	return defaultPack, defaultErr
}

// Load parses the embedded sources. It is exported for tests and for callers
// that want to fail before the first lookup.
func Load() (*Pack, error) {
	p := &Pack{sources: map[string]*source{}}
	for _, name := range []string{"attack", "wstg", "cwe", "kb"} {
		raw, err := dataFS.ReadFile("data/" + name + ".json")
		if err != nil {
			return nil, fmt.Errorf("knowledge: read %s: %w", name, err)
		}
		var file struct {
			Source      string  `json:"source"`
			Title       string  `json:"title"`
			License     string  `json:"license"`
			LicenseURL  string  `json:"license_url"`
			SourceURL   string  `json:"source_url"`
			RetrievedAt string  `json:"retrieved_at"`
			Entries     []Entry `json:"entries"`
		}
		if err := json.Unmarshal(raw, &file); err != nil {
			return nil, fmt.Errorf("knowledge: parse %s: %w", name, err)
		}
		if file.Source != name {
			return nil, fmt.Errorf("knowledge: %s.json declares source %q", name, file.Source)
		}
		if len(file.Entries) == 0 {
			return nil, fmt.Errorf("knowledge: %s has no entries", name)
		}
		s := &source{
			info: SourceInfo{
				Source:      file.Source,
				Title:       file.Title,
				License:     file.License,
				LicenseURL:  file.LicenseURL,
				SourceURL:   file.SourceURL,
				RetrievedAt: file.RetrievedAt,
				Entries:     len(file.Entries),
			},
			entries: file.Entries,
			byID:    make(map[string]int, len(file.Entries)),
		}
		for i, e := range file.Entries {
			id := strings.ToUpper(strings.TrimSpace(e.ID))
			if id == "" || strings.TrimSpace(e.Name) == "" {
				return nil, fmt.Errorf("knowledge: %s has an entry without id or name", name)
			}
			if _, exists := s.byID[id]; exists {
				return nil, fmt.Errorf("knowledge: %s has duplicate id %s", name, id)
			}
			s.byID[id] = i
		}
		p.sources[name] = s
		p.names = append(p.names, name)
	}
	src, playbooks, err := loadPlaybooks()
	if err != nil {
		return nil, err
	}
	p.sources["cve-playbooks"] = src
	p.names = append(p.names, "cve-playbooks")
	p.playbooks = playbooks
	sort.Strings(p.names)
	return p, nil
}

// loadPlaybooks parses the embedded Cerberos CVE playbook registry and
// synthesizes searchable Entry records for it (so knowledge_lookup can query
// it like any other source).
func loadPlaybooks() (*source, []CVEPlaybook, error) {
	const name = "cve-playbooks"
	raw, err := dataFS.ReadFile("data/" + name + ".json")
	if err != nil {
		return nil, nil, fmt.Errorf("knowledge: read %s: %w", name, err)
	}
	var file struct {
		Source      string        `json:"source"`
		Title       string        `json:"title"`
		License     string        `json:"license"`
		LicenseURL  string        `json:"license_url"`
		SourceURL   string        `json:"source_url"`
		RetrievedAt string        `json:"retrieved_at"`
		Entries     []CVEPlaybook `json:"entries"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, nil, fmt.Errorf("knowledge: parse %s: %w", name, err)
	}
	if file.Source != name {
		return nil, nil, fmt.Errorf("knowledge: %s.json declares source %q", name, file.Source)
	}
	if len(file.Entries) == 0 {
		return nil, nil, fmt.Errorf("knowledge: %s has no entries", name)
	}
	s := &source{
		info: SourceInfo{
			Source:      file.Source,
			Title:       file.Title,
			License:     file.License,
			LicenseURL:  file.LicenseURL,
			SourceURL:   file.SourceURL,
			RetrievedAt: file.RetrievedAt,
			Entries:     len(file.Entries),
		},
		entries: make([]Entry, 0, len(file.Entries)),
		byID:    make(map[string]int, len(file.Entries)),
	}
	for _, p := range file.Entries {
		id := strings.ToUpper(strings.TrimSpace(p.ID))
		if id == "" || strings.TrimSpace(p.Title) == "" {
			return nil, nil, fmt.Errorf("knowledge: %s has an entry without id or title", name)
		}
		if _, exists := s.byID[id]; exists {
			return nil, nil, fmt.Errorf("knowledge: %s has duplicate id %s", name, id)
		}
		tags := append([]string{}, p.CVEs...)
		tags = append(tags, p.ProductMatchers...)
		tags = append(tags, p.VulnType, p.Severity)
		desc := strings.Join(append([]string{p.Title}, p.ExploitHints...), "\n")
		url := ""
		if len(p.References) > 0 {
			url = p.References[0]
		}
		s.byID[id] = len(s.entries)
		s.entries = append(s.entries, Entry{
			ID:          p.ID,
			Name:        p.Title,
			Category:    []string{p.VulnType, p.Severity},
			Description: desc,
			URL:         url,
			Tags:        tags,
			References:  p.References,
		})
	}
	return s, file.Entries, nil
}

// Playbooks returns the embedded CVE playbook registry in file order.
func (p *Pack) Playbooks() []CVEPlaybook {
	if p == nil {
		return nil
	}
	out := make([]CVEPlaybook, len(p.playbooks))
	copy(out, p.playbooks)
	return out
}

// PlaybookByID returns one playbook by case-insensitive id, or nil.
func (p *Pack) PlaybookByID(id string) *CVEPlaybook {
	if p == nil {
		return nil
	}
	id = strings.TrimSpace(id)
	for i := range p.playbooks {
		if strings.EqualFold(p.playbooks[i].ID, id) {
			pb := p.playbooks[i]
			return &pb
		}
	}
	return nil
}

// PlaybookMatch pairs a playbook with the queried product/version that fell
// inside its affected window.
type PlaybookMatch struct {
	Playbook CVEPlaybook `json:"playbook"`
	Product  string      `json:"product"`
	Version  string      `json:"version"`
}

type parsedVersion struct {
	major, minor, patch int
	raw                 string
}

func parseVersion(input string) (parsedVersion, bool) {
	input = strings.TrimSpace(input)
	if input == "" {
		return parsedVersion{}, false
	}
	var major, minor, patch int
	n, err := fmt.Sscanf(input, "%d.%d.%d", &major, &minor, &patch)
	if err != nil && n < 2 {
		return parsedVersion{}, false
	}
	if n == 2 {
		// Only accept "major.minor" without a garbage third component.
		rest := input
		if i := strings.IndexAny(rest, "."); i >= 0 {
			rest = rest[i+1:]
			if j := strings.IndexAny(rest, "."); j >= 0 {
				tail := rest[j+1:]
				if len(tail) > 0 && tail[0] >= '0' && tail[0] <= '9' {
					return parsedVersion{}, false
				}
			}
		}
	}
	if major < 0 || minor < 0 || patch < 0 {
		return parsedVersion{}, false
	}
	return parsedVersion{major: major, minor: minor, patch: patch, raw: fmt.Sprintf("%d.%d.%d", major, minor, patch)}, true
}

func compareVersion(a, b parsedVersion) int {
	switch {
	case a.major != b.major:
		if a.major < b.major {
			return -1
		}
		return 1
	case a.minor != b.minor:
		if a.minor < b.minor {
			return -1
		}
		return 1
	case a.patch != b.patch:
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	return 0
}

func productMatches(pb CVEPlaybook, product string) bool {
	lower := strings.ToLower(product)
	for _, m := range pb.ProductMatchers {
		if m != "" && strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

var phpFixedVersions = []string{"8.2.35", "8.3.36", "8.4.27", "8.5.12"}

// phpAffected mirrors Cerberos classifyPhpExposure: <= 8.1 is EOL and
// affected; maintained branches are affected below their fixed release.
func phpAffected(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return false
	}
	if v.major < 8 || (v.major == 8 && v.minor <= 1) {
		return true
	}
	for _, f := range phpFixedVersions {
		fv, ok := parseVersion(f)
		if !ok || fv.major != v.major || fv.minor != v.minor {
			continue
		}
		return compareVersion(v, fv) < 0
	}
	return false
}

// VersionAffected reports whether product/version falls inside the playbook's
// affected window. Unknown or unparsable versions never match (a version match
// is a lead, not a finding).
func VersionAffected(pb CVEPlaybook, product, version string) bool {
	if !productMatches(pb, product) {
		return false
	}
	if pb.VulnType == "php-rce" {
		return phpAffected(version)
	}
	parsed, ok := parseVersion(version)
	if !ok {
		return false
	}
	if eol := pb.VersionRange.EolMax; eol != nil {
		if parsed.major < eol.Major || (parsed.major == eol.Major && parsed.minor <= eol.Minor) {
			return true
		}
	}
	if len(pb.VersionRange.AffectedWindows) > 0 {
		for _, w := range pb.VersionRange.AffectedWindows {
			lo, okLo := parseVersion(w.MinInclusive)
			hi, okHi := parseVersion(w.MaxInclusive)
			if okLo && okHi && compareVersion(parsed, lo) >= 0 && compareVersion(parsed, hi) <= 0 {
				return true
			}
		}
		return false
	}
	if len(pb.VersionRange.AffectedMinors) > 0 {
		minorKey := fmt.Sprintf("%d.%d", parsed.major, parsed.minor)
		found := false
		for _, m := range pb.VersionRange.AffectedMinors {
			if m == minorKey {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		for _, f := range pb.VersionRange.FixedIn {
			fv, ok := parseVersion(f)
			if ok && fv.major == parsed.major && fv.minor == parsed.minor {
				return compareVersion(parsed, fv) < 0
			}
		}
		return true
	}
	for _, f := range pb.VersionRange.FixedIn {
		fv, ok := parseVersion(f)
		if ok && compareVersion(parsed, fv) < 0 {
			return true
		}
	}
	return false
}

// MatchPlaybooks returns every playbook whose product matcher matches and
// whose version window contains version. Pure: no I/O, no network.
func (p *Pack) MatchPlaybooks(product, version string) []PlaybookMatch {
	if p == nil || strings.TrimSpace(product) == "" || strings.TrimSpace(version) == "" {
		return nil
	}
	out := []PlaybookMatch{}
	for _, pb := range p.playbooks {
		if VersionAffected(pb, product, version) {
			out = append(out, PlaybookMatch{Playbook: pb, Product: product, Version: version})
		}
	}
	return out
}

// SearchPlaybooks returns playbooks whose cves, id, title, vuln type or
// exploit hints contain all query tokens.
func (p *Pack) SearchPlaybooks(query string, limit int) ([]CVEPlaybook, int) {
	if p == nil {
		return nil, 0
	}
	q := strings.TrimSpace(strings.ToLower(query))
	if q == "" {
		return nil, 0
	}
	if pb := p.PlaybookByID(q); pb != nil {
		return []CVEPlaybook{*pb}, 1
	}
	tokens := strings.Fields(q)
	type hit struct {
		pb    CVEPlaybook
		score int
	}
	hits := make([]hit, 0, 8)
	for _, pb := range p.playbooks {
		hay := strings.ToLower(strings.Join([]string{
			pb.ID, pb.Title, pb.VulnType, pb.Severity, pb.CVEFamily,
			strings.Join(pb.CVEs, " "), strings.Join(pb.ProductMatchers, " "),
			strings.Join(pb.ExploitHints, " "),
		}, " "))
		if !containsAll(hay, tokens) {
			continue
		}
		score := 1
		if strings.Contains(strings.ToLower(pb.Title), q) {
			score += 3
		}
		for _, cve := range pb.CVEs {
			if strings.EqualFold(cve, q) {
				score += 5
			}
		}
		hits = append(hits, hit{pb: pb, score: score})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].pb.ID < hits[j].pb.ID
	})
	total := len(hits)
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]CVEPlaybook, len(hits))
	for i := range hits {
		out[i] = hits[i].pb
	}
	return out, total
}

// SourceNames returns the embedded source names in stable order.
func (p *Pack) SourceNames() []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(p.names))
	copy(out, p.names)
	return out
}

// SourceInfo returns the metadata for one source.
func (p *Pack) SourceInfo(name string) (SourceInfo, bool) {
	if p == nil {
		return SourceInfo{}, false
	}
	s, ok := p.sources[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return SourceInfo{}, false
	}
	return s.info, true
}

// Search returns up to limit matches for query in one source and the total
// number of matches before the limit. An exact id wins and returns one entry.
func (p *Pack) Search(source, query string, limit int) ([]Entry, int, error) {
	if p == nil {
		return nil, 0, fmt.Errorf("knowledge pack is not loaded")
	}
	s, ok := p.sources[strings.ToLower(strings.TrimSpace(source))]
	if !ok {
		return nil, 0, fmt.Errorf("unknown knowledge source %q (valid: %s)", source, strings.Join(p.names, ", "))
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, 0, fmt.Errorf("query is required")
	}
	if i, ok := s.byID[strings.ToUpper(q)]; ok {
		return []Entry{s.entries[i]}, 1, nil
	}
	tokens := strings.Fields(strings.ToLower(q))
	if len(tokens) == 0 {
		return nil, 0, fmt.Errorf("query is required")
	}
	type hit struct {
		entry Entry
		score int
	}
	hits := make([]hit, 0, 16)
	lowerQuery := strings.ToLower(q)
	for _, e := range s.entries {
		hay := strings.ToLower(strings.Join([]string{
			e.ID, e.Name, strings.Join(e.Category, " "), e.Status, e.Description, strings.Join(e.Tags, " "),
		}, " "))
		if !containsAll(hay, tokens) {
			continue
		}
		score := 1
		name := strings.ToLower(e.Name)
		id := strings.ToLower(e.ID)
		switch {
		case strings.HasPrefix(name, lowerQuery):
			score += 4
		case strings.Contains(name, lowerQuery):
			score += 3
		}
		if strings.HasPrefix(id, lowerQuery) {
			score += 2
		}
		hits = append(hits, hit{entry: e, score: score})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].entry.ID < hits[j].entry.ID
	})
	total := len(hits)
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]Entry, len(hits))
	for i := range hits {
		out[i] = hits[i].entry
	}
	return out, total, nil
}

func containsAll(hay string, tokens []string) bool {
	for _, token := range tokens {
		if !strings.Contains(hay, token) {
			return false
		}
	}
	return true
}
