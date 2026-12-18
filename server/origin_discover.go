// Origin discovery (Cerberos port, Phase 2.4).
//
// Original: apps/worker/src/services/origin-discovery.ts
// Copyright (C) 2025 Keygraph, Inc. — AGPL-3.0-or-later.
//
// When a target sits behind Cloudflare (or any reverse proxy), the publicly
// resolved IP belongs to the CDN, not the application. origin_discover queries
// passive sources (certificate transparency, DNS history) for candidate origin
// IPs, validates each candidate with an HTTPS GET addressed to the apex
// (Host: <apex>) against the public apex fingerprint, and records the result
// as a fact. It NEVER modifies the task scope: the operator/agent promotes
// confirmed IPs explicitly.
package server

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	originDiscoverMaxCandidates = 20
	originDiscoverMaxHosts      = 50
	originDiscoverMaxBody       = 4 << 20
	originDiscoverTimeout       = 10 * time.Second
)

// originCandidate is one candidate origin IP with its source and validation.
type originCandidate struct {
	IP                 string `json:"ip"`
	Source             string `json:"source"`
	Via                string `json:"via,omitempty"`
	Confirmed          bool   `json:"confirmed"`
	ValidationNote     string `json:"validation_note,omitempty"`
	Status             int    `json:"status,omitempty"`
	ContentLengthDelta int64  `json:"content_length_delta,omitempty"`
	TitleMatch         bool   `json:"title_match,omitempty"`
}

type originSourceError struct {
	Source string `json:"source"`
	Error  string `json:"error"`
}

// originDiscoverDeps are the external effects of origin discovery. They are
// injected so tests can drive every source and validation deterministically.
type originDiscoverDeps struct {
	// fetch issues a GET for a passive source (or the public apex baseline).
	fetch func(ctx context.Context, rawURL string, headers map[string]string) (int, []byte, error)
	// resolve returns the A records of a host.
	resolve func(ctx context.Context, host string) ([]string, error)
	// probe issues an HTTPS GET https://<apex>/ that actually connects to ip,
	// with TLS SNI + Host: apex. Returns the HTTP status and body.
	probe func(ctx context.Context, ip, apex string) (int, []byte, error)
}

// originDiscoverCloudflareCIDRs are the Cloudflare IPv4 ranges; candidate IPs
// inside them are CDN addresses, not origins.
var originDiscoverCloudflareCIDRs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

var originDiscoverCFPrefixes = func() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(originDiscoverCloudflareCIDRs))
	for _, c := range originDiscoverCloudflareCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		}
	}
	return out
}()

// isCloudflareIP reports whether ip is inside a Cloudflare-owned IPv4 CIDR.
func isCloudflareIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.Is4() {
		return false
	}
	for _, p := range originDiscoverCFPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var originReservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// isPublicOriginIPv4 reports whether ip is a public IPv4 address usable as a
// candidate origin (excludes RFC1918, loopback, link-local, multicast, doc and
// other reserved ranges). IPv6 candidates are not supported (v1 parity).
func isPublicOriginIPv4(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.Is4() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range originReservedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

var originIPv4Pattern = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)

func originNormalizeHost(raw, apex string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	name = strings.TrimSuffix(name, ".")
	name = strings.TrimPrefix(name, "*.")
	if name == "" {
		return ""
	}
	if name != apex && !strings.HasSuffix(name, "."+apex) {
		return ""
	}
	return name
}

// parseCrtShHosts extracts apex + subdomain names from a crt.sh JSON
// response (array of {name_value, common_name}).
func parseCrtShHosts(body []byte, apex string) []string {
	var rows []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if json.Unmarshal(body, &rows) != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, row := range rows {
		for _, raw := range regexp.MustCompile(`[\s,]+`).Split(row.NameValue, -1) {
			if name := originNormalizeHost(raw, apex); name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
		if name := originNormalizeHost(row.CommonName, apex); name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// parseCertSpotterHosts extracts apex + subdomain names from a Cert Spotter
// issuances response (array of {dns_names}).
func parseCertSpotterHosts(body []byte, apex string) []string {
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if json.Unmarshal(body, &rows) != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, row := range rows {
		for _, raw := range row.DNSNames {
			if name := originNormalizeHost(raw, apex); name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// parseHackerTargetIPs extracts candidate (ip, via host) pairs from a
// hackertarget dnsquery response (lines of "host,ip"). When no structured row
// matches, it falls back to scraping IPv4 tokens from the response body.
func parseHackerTargetIPs(text, apex string) []originCandidate {
	out := []originCandidate{}
	seen := map[string]bool{}
	structured := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
		if len(fields) < 2 {
			continue
		}
		host := originNormalizeHost(fields[0], apex)
		ip := strings.TrimSpace(fields[1])
		if host == "" || net.ParseIP(ip) == nil || net.ParseIP(ip).To4() == nil {
			continue
		}
		structured = true
		if seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, originCandidate{IP: ip, Via: host})
	}
	if structured {
		return out
	}
	for _, m := range originIPv4Pattern.FindAllStringSubmatch(text, -1) {
		ip := m[1]
		if seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, originCandidate{IP: ip})
	}
	return out
}

var viewDNSRowPattern = regexp.MustCompile(`(?i)<tr[^>]*>\s*<td[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</td>`)

// parseViewDNSIPs extracts IPv4 addresses from a viewdns.info iphistory page.
// The structured table pattern is tried first (bounded to 100 rows), with a
// loose IP-token fallback bounded to 50 when the table schema drifts.
func parseViewDNSIPs(html string) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(ip string) {
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	for _, m := range viewDNSRowPattern.FindAllStringSubmatch(html, 100) {
		add(m[1])
	}
	if len(out) == 0 {
		for _, m := range originIPv4Pattern.FindAllStringSubmatch(html, 50) {
			add(m[1])
		}
	}
	return out
}

// parseSecurityTrailsIPs extracts A-record IPs from a SecurityTrails
// /v1/history/{host}/dns/a response.
func parseSecurityTrailsIPs(body []byte) []string {
	var resp struct {
		Records []struct {
			Values []struct {
				IP string `json:"ip"`
			} `json:"values"`
		} `json:"records"`
	}
	if json.Unmarshal(body, &resp) != nil {
		return nil
	}
	out := []string{}
	seen := map[string]bool{}
	for _, r := range resp.Records {
		for _, v := range r.Values {
			if ip := strings.TrimSpace(v.IP); ip != "" && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

// parseShodanIPs extracts A-record IPs from a Shodan /dns/domain response.
func parseShodanIPs(body []byte) []string {
	var resp struct {
		Data []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &resp) != nil {
		return nil
	}
	out := []string{}
	seen := map[string]bool{}
	for _, e := range resp.Data {
		if e.Type == "A" {
			if ip := strings.TrimSpace(e.Value); ip != "" && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

// parseCensysIPs extracts host IPs from a Censys v2 hosts search response.
func parseCensysIPs(body []byte) []string {
	var resp struct {
		Result struct {
			Hits []struct {
				IP string `json:"ip"`
			} `json:"hits"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &resp) != nil {
		return nil
	}
	out := []string{}
	seen := map[string]bool{}
	for _, h := range resp.Result.Hits {
		if ip := strings.TrimSpace(h.IP); ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out
}

var originTitlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// extractHTMLTitle returns the trimmed <title> text (max 256 chars), or "".
func extractHTMLTitle(body string) string {
	m := originTitlePattern.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	title := strings.TrimSpace(strings.Join(strings.Fields(m[1]), " "))
	if r := []rune(title); len(r) > 256 {
		title = string(r[:256])
	}
	return title
}

// compareOriginFingerprint compares a candidate's response with the public
// apex baseline using the Cerberos heuristic: status 2xx/3xx and (title match
// OR body length within 10% of the baseline). Returns confirmed, the absolute
// content-length delta, titleMatch and a human-readable note.
func compareOriginFingerprint(baselineBody []byte, baselineOK bool, status int, body []byte) (confirmed bool, delta int64, titleMatch bool, note string) {
	if !baselineOK {
		return false, 0, false, fmt.Sprintf("status %d, body=%db (no baseline)", status, len(body))
	}
	title := extractHTMLTitle(string(body))
	baseTitle := extractHTMLTitle(string(baselineBody))
	titleMatch = title != "" && baseTitle != "" && title == baseTitle
	d := int64(len(body)) - int64(len(baselineBody))
	if d < 0 {
		d = -d
	}
	delta = d
	if status >= 200 && status < 400 && (titleMatch || (len(baselineBody) > 0 && d*10 < int64(len(baselineBody)))) {
		return true, delta, titleMatch, "fingerprint match: title or body length within 10% of public apex"
	}
	return false, delta, titleMatch, fmt.Sprintf("status %d, body=%db, public=%db", status, len(body), len(baselineBody))
}

// originDiscoverClient builds the passive-source HTTP client: egress governor
// applied (noise profile pacing), 10s timeout, redirect following limited by
// the default client (10 hops).
func originDiscoverHTTPClient(namespace string) *http.Client {
	base := &http.Transport{Proxy: http.ProxyFromEnvironment}
	return &http.Client{
		Timeout:   originDiscoverTimeout,
		Transport: egress.Current().Transport(namespace, base),
	}
}

// originProbeTransport dials a candidate IP while the request URL/TLS keep
// the apex as Host/SNI: the validation request addresses the apex, the
// connection goes to the candidate. Candidate probing is authorized by the
// apex being in the task scope plus the allow_origin_probe action policy.
func originProbeTransport(ip, apex string) *http.Transport {
	dialer := &net.Dialer{Timeout: originDiscoverTimeout, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			port := "443"
			if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
				port = p
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
		TLSClientConfig:     &tls.Config{ServerName: apex, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: originDiscoverTimeout,
	}
}

func defaultOriginDiscoverDeps() *originDiscoverDeps {
	fetchClient := originDiscoverHTTPClient("origin_discover")
	fetch := func(ctx context.Context, rawURL string, headers map[string]string) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("User-Agent", "artex-origin-discovery/1.0")
		req.Header.Set("Accept", "application/json, text/plain, */*")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := fetchClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, originDiscoverMaxBody))
		if err != nil {
			return resp.StatusCode, nil, err
		}
		return resp.StatusCode, body, nil
	}
	resolve := func(ctx context.Context, host string) ([]string, error) {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, a.Unmap().String())
		}
		return out, nil
	}
	probe := func(ctx context.Context, ip, apex string) (int, []byte, error) {
		client := &http.Client{
			Timeout:   originDiscoverTimeout,
			Transport: originProbeTransport(ip, apex),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+apex+"/", nil)
		if err != nil {
			return 0, nil, err
		}
		req.Host = apex
		req.Header.Set("User-Agent", "artex-origin-discovery/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, originDiscoverMaxBody))
		if err != nil {
			return resp.StatusCode, nil, err
		}
		return resp.StatusCode, body, nil
	}
	return &originDiscoverDeps{fetch: fetch, resolve: resolve, probe: probe}
}

func (s *Server) originDiscoverRuntime() *originDiscoverDeps {
	if s.originDeps != nil {
		return s.originDeps
	}
	return defaultOriginDiscoverDeps()
}

type originRunResult struct {
	Apex       string              `json:"apex"`
	Candidates []originCandidate   `json:"candidates"`
	Errors     []originSourceError `json:"errors"`
	Truncated  bool                `json:"truncated,omitempty"`
}

func truncatedOriginError(msg string) string {
	msg = strings.Join(strings.Fields(msg), " ")
	if r := []rune(msg); len(r) > 200 {
		msg = string(r[:200]) + "…"
	}
	return msg
}

// runOriginDiscover queries all configured passive sources, filters and
// dedupes candidates (public IPv4, non-Cloudflare, capped at 20) and validates
// them against the public apex fingerprint.
func runOriginDiscover(ctx context.Context, deps *originDiscoverDeps, apex string, validate bool) originRunResult {
	res := originRunResult{Apex: apex, Candidates: []originCandidate{}, Errors: []originSourceError{}}
	candByIP := map[string]int{}
	truncated := false
	collect := func(ip, source, via string) {
		ip = strings.TrimSpace(ip)
		if !isPublicOriginIPv4(ip) || isCloudflareIP(ip) {
			return
		}
		if idx, ok := candByIP[ip]; ok {
			if res.Candidates[idx].Via == "" && via != "" {
				res.Candidates[idx].Via = via
			}
			return
		}
		if len(res.Candidates) >= originDiscoverMaxCandidates {
			truncated = true
			return
		}
		candByIP[ip] = len(res.Candidates)
		res.Candidates = append(res.Candidates, originCandidate{IP: ip, Source: source, Via: via})
	}
	addErr := func(source string, err error) {
		res.Errors = append(res.Errors, originSourceError{Source: source, Error: truncatedOriginError(err.Error())})
	}
	fetchSource := func(source, rawURL string, headers map[string]string) ([]byte, bool) {
		status, body, err := deps.fetch(ctx, rawURL, headers)
		if err != nil {
			addErr(source, err)
			return nil, false
		}
		if status < 200 || status >= 300 {
			addErr(source, fmt.Errorf("HTTP %d", status))
			return nil, false
		}
		return body, true
	}
	resolveHosts := func(source string, hosts []string) {
		if len(hosts) > originDiscoverMaxHosts {
			hosts = hosts[:originDiscoverMaxHosts]
		}
		for _, host := range hosts {
			ips, err := deps.resolve(ctx, host)
			if err != nil {
				continue
			}
			for _, ip := range ips {
				collect(ip, source, host)
			}
		}
	}

	// crt.sh — certificate transparency (direct-IP cert SANs are gold).
	if body, ok := fetchSource("crt.sh", "https://crt.sh/?q=%25."+url.QueryEscape(apex)+"&output=json", nil); ok {
		resolveHosts("crt.sh", parseCrtShHosts(body, apex))
	}
	// certspotter — alternate CT mirror.
	if body, ok := fetchSource("certspotter", "https://api.certspotter.com/v1/issuances?domain="+url.QueryEscape(apex)+"&include_subdomains=true&expand=dns_names", nil); ok {
		resolveHosts("certspotter", parseCertSpotterHosts(body, apex))
	}
	// hackertarget — DNS lookup / history.
	if body, ok := fetchSource("hackertarget", "https://api.hackertarget.com/dnsquery/?q="+url.QueryEscape(apex), nil); ok {
		for _, c := range parseHackerTargetIPs(string(body), apex) {
			collect(c.IP, "hackertarget", c.Via)
		}
	}
	// viewdns.info — passive DNS history (HTML table).
	if body, ok := fetchSource("viewdns", "https://viewdns.info/iphistory/?domain="+url.QueryEscape(apex), nil); ok {
		for _, ip := range parseViewDNSIPs(string(body)) {
			collect(ip, "viewdns", "")
		}
	}
	// Optional keyed sources (skipped when the env var is unset).
	if key := strings.TrimSpace(envOrigin("SECURITYTRAILS_API_KEY")); key != "" {
		if body, ok := fetchSource("securitytrails", "https://api.securitytrails.com/v1/history/"+url.QueryEscape(apex)+"/dns/a", map[string]string{"APIKEY": key}); ok {
			for _, ip := range parseSecurityTrailsIPs(body) {
				collect(ip, "securitytrails", "")
			}
		}
	}
	if key := strings.TrimSpace(envOrigin("SHODAN_API_KEY")); key != "" {
		rawURL := "https://api.shodan.io/dns/domain/" + url.QueryEscape(apex) + "?key=" + url.QueryEscape(key)
		if body, ok := fetchSource("shodan", rawURL, nil); ok {
			for _, ip := range parseShodanIPs(body) {
				collect(ip, "shodan", "")
			}
		}
	}
	if id, secret := strings.TrimSpace(envOrigin("CENSYS_API_ID")), strings.TrimSpace(envOrigin("CENSYS_API_SECRET")); id != "" && secret != "" {
		q := url.QueryEscape("services.tls.certificates.leaf_data.names: " + apex)
		if body, ok := fetchSource("censys", "https://search.censys.io/api/v2/hosts/search?q="+q+"&per_page=50", map[string]string{"Authorization": "Basic " + basicAuth(id, secret)}); ok {
			for _, ip := range parseCensysIPs(body) {
				collect(ip, "censys", "")
			}
		}
	}
	res.Truncated = truncated

	if !validate || len(res.Candidates) == 0 {
		return res
	}
	// Baseline fingerprint of the public apex.
	baselineOK := false
	var baselineBody []byte
	if status, body, err := deps.fetch(ctx, "https://"+apex+"/", nil); err == nil && status >= 200 && status < 500 {
		baselineOK = true
		baselineBody = body
	}
	for i := range res.Candidates {
		status, body, err := deps.probe(ctx, res.Candidates[i].IP, apex)
		if err != nil {
			res.Candidates[i].ValidationNote = "validation failed: " + truncatedOriginError(err.Error())
			continue
		}
		confirmed, delta, titleMatch, note := compareOriginFingerprint(baselineBody, baselineOK, status, body)
		res.Candidates[i].Confirmed = confirmed
		res.Candidates[i].Status = status
		res.Candidates[i].ContentLengthDelta = delta
		res.Candidates[i].TitleMatch = titleMatch
		res.Candidates[i].ValidationNote = note
	}
	return res
}

// envOrigin is a test seam for the keyed optional sources.
var envOrigin = func(key string) string { return strings.TrimSpace(os.Getenv(key)) }

func renderOriginDeliverable(res originRunResult) string {
	var b strings.Builder
	confirmed := 0
	for _, c := range res.Candidates {
		if c.Confirmed {
			confirmed++
		}
	}
	fmt.Fprintf(&b, "# Origin IP Discovery\n\n**Apex**: `%s`\n**Candidates found**: %d\n**Validation pass**: %d confirmed of %d\n\n", res.Apex, len(res.Candidates), confirmed, len(res.Candidates))
	if len(res.Candidates) > 0 {
		b.WriteString("## Candidate IPs\n\n| IP | Source | Via | Confirmed | Note |\n|----|--------|-----|-----------|------|\n")
		for _, c := range res.Candidates {
			via := c.Via
			if via == "" {
				via = "_-_"
			}
			yes := "no"
			if c.Confirmed {
				yes = "YES"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", c.IP, c.Source, via, yes, strings.ReplaceAll(c.ValidationNote, "|", "/"))
		}
		b.WriteString("\n")
	}
	if res.Truncated {
		fmt.Fprintf(&b, "_Candidate list truncated at %d IPs._\n\n", originDiscoverMaxCandidates)
	}
	if len(res.Errors) > 0 {
		b.WriteString("## Source errors\n\n")
		for _, e := range res.Errors {
			fmt.Fprintf(&b, "- **%s**: %s\n", e.Source, e.Error)
		}
		b.WriteString("\n")
	}
	b.WriteString("## How to use this\n\n")
	b.WriteString("- Candidate IPs are NOT in the task scope yet. Promote only confirmed IPs explicitly: `add_task_scope` with kind `ip` and value `<ip>` (or `POST /api/tasks/{id}/scope`).\n")
	b.WriteString("- Confirmed origin IPs let you probe the application directly with `Host: <apex>` (e.g. `curl --resolve <apex>:443:<ip>` or `cf_fetch`).\n")
	b.WriteString("- Unconfirmed candidates may still be true origins behind a different vhost — try `Host: admin.<apex>`, `Host: dev.<apex>`, etc.\n")
	return b.String()
}

var originApexPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func normalizeOriginApex(raw string) (string, error) {
	apex := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(apex, "http://") || strings.HasPrefix(apex, "https://") {
		if u, err := url.Parse(apex); err == nil && u.Hostname() != "" {
			apex = strings.TrimSuffix(u.Hostname(), ".")
		}
	}
	apex = strings.TrimSuffix(apex, ".")
	apex = strings.TrimPrefix(apex, "*.")
	if apex == "" || !originApexPattern.MatchString(apex) || len(apex) > 253 {
		return "", fmt.Errorf("apex %q is not a valid domain name", raw)
	}
	if net.ParseIP(apex) != nil {
		return "", fmt.Errorf("apex %q is an IP address; origin discovery takes the apex domain name", raw)
	}
	return apex, nil
}

// originApexInTaskScope reports whether apex matches a declared root_domain
// (or exact subdomain) task scope entry of the task or its source tasks.
func originApexInTaskScope(pg *db.DB, taskID int64, apex string) (bool, error) {
	scopes, err := pg.Assets().ListTaskScopeWithSources(taskID)
	if err != nil {
		return false, err
	}
	for _, sc := range scopes {
		kind := strings.ToLower(strings.TrimSpace(sc.Kind))
		if kind != "root_domain" && kind != "subdomain" {
			continue
		}
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Domain), "."))
		if d == apex {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) toolOriginDiscover() actool.CoreTool {
	return wrTool("origin_discover",
		"Discover candidate origin IPs behind Cloudflare/reverse proxy for the task's in-scope apex domain via passive sources (crt.sh, certspotter, hackertarget, viewdns and optional keyed SecurityTrails/Shodan/Censys), then validate each candidate with an HTTPS GET addressed to the apex (Host: <apex>) compared with the public apex fingerprint. Preconditions: apex must match a declared root_domain/subdomain in the task scope AND the task action policy must have allow_origin_probe=true — otherwise nothing is probed. Candidates are capped at 20 public non-Cloudflare IPv4s; the validation probe connects to candidate IPs directly (authorized by the policy). Results are recorded as an 'origin_candidates' fact and returned with a deliverable Markdown. Scope is NEVER modified automatically: promote only confirmed IPs yourself with add_task_scope (kind 'ip') after checking the result.",
		objSchema(map[string]any{
			"apex":     strParam("apex domain in the task scope, e.g. example.com"),
			"validate": map[string]any{"type": "boolean", "description": "optional: run the validation pass (default true); false returns passive candidates only"},
		}, "apex"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Apex     string `json:"apex"`
				Validate *bool  `json:"validate"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("invalid origin_discover arguments: " + err.Error()), nil
			}
			apex, err := normalizeOriginApex(args.Apex)
			if err != nil {
				return actool.Errorf("origin_discover: " + err.Error()), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("origin_discover requires a task context (call it from a task run, not a manual chat)"), nil
			}
			task := s.m.ResolveTask(fmt.Sprintf("%d", ri.TaskID))
			if task == nil {
				return actool.Errorf(fmt.Sprintf("origin_discover: task %d not found", ri.TaskID)), nil
			}
			inScope, err := originApexInTaskScope(s.m.pg, ri.TaskID, apex)
			if err != nil {
				return actool.Errorf("origin_discover: read task scope: " + err.Error()), nil
			}
			if !inScope {
				return actool.Errorf(fmt.Sprintf("origin_discover: apex %q is not a declared root_domain/subdomain in task %d scope; add it to the task scope first (nothing was probed)", apex, ri.TaskID)), nil
			}
			policy, err := task.Store.GetActionPolicy()
			if err != nil {
				return actool.Errorf("origin_discover: read action policy: " + err.Error()), nil
			}
			if !policy.AllowOriginProbe {
				return actool.Errorf(fmt.Sprintf("origin_discover: the task action policy does not allow origin probing; set allow_origin_probe=true first (action_policy tool or PUT /api/tasks/%d/action-policy). Nothing was probed.", ri.TaskID)), nil
			}
			// The apex URL must pass the target gate when the gate is on.
			if gate := intercept.GateRenderedURL(ctx, "origin_discover", "https://"+apex+"/"); gate.Code != "" {
				return actool.Errorf(fmt.Sprintf("origin_discover blocked by the target gate: %s: %s", gate.Code, gate.Reason)), nil
			}
			validate := true
			if args.Validate != nil {
				validate = *args.Validate
			}
			runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			res := runOriginDiscover(runCtx, s.originDiscoverRuntime(), apex, validate)
			deliverable := renderOriginDeliverable(res)

			confirmedIPs := []string{}
			for _, c := range res.Candidates {
				if c.Confirmed {
					confirmedIPs = append(confirmedIPs, c.IP)
				}
			}
			factID, factErr := task.Store.AddNode(db.KindFact, map[string]any{
				"type":          "origin_candidates",
				"summary":       fmt.Sprintf("Origin candidates for %s: %d found, %d confirmed", apex, len(res.Candidates), len(confirmedIPs)),
				"apex":          apex,
				"candidates":    res.Candidates,
				"confirmed_ips": confirmedIPs,
				"errors":        res.Errors,
				"note":          "candidate IPs are supporting intel only; promote confirmed IPs to scope explicitly (add_task_scope kind=ip)",
			}, 0, "confirmed", "origin_discover", nil)
			out := map[string]any{
				"apex":             apex,
				"candidates":       res.Candidates,
				"confirmed_ips":    confirmedIPs,
				"errors":           res.Errors,
				"truncated":        res.Truncated,
				"deliverable_md":   deliverable,
				"scope_changed":    false,
				"promotion":        "No scope changes were made. To promote a confirmed origin IP, call add_task_scope with kind 'ip' and value '<ip>' (or POST /api/tasks/{id}/scope) after operator/agent review; never promote unconfirmed candidates automatically.",
				"recorded_as_fact": factID > 0,
			}
			if factErr != nil {
				out["fact_error"] = factErr.Error()
			} else if factID > 0 {
				out["fact_id"] = factID
			}
			return jsonResult(out)
		})
}

// seedOriginDiscover registers origin_discover with default agent bindings.
func (s *Server) seedOriginDiscover() error {
	t := s.toolOriginDiscover()
	schema, _ := json.Marshal(t.InputSchema())
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["planner","pentest","worker"]`))
}

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}
