package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	urlpkg "net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	cdnNone      = "none"
	cdnSuspected = "suspected"
	cdnConfirmed = "confirmed"
)

var cnameCDNSignals = []string{
	"cloudfront", "fastly", "akamai", "cloudflare", "impervadns", "aaplimg",
	"azureedge", "cdn77", "keycdn", "stackpath", "limelight", "edgecast",
	"gcdn", "b-cdn", "bunnycdn", "sucuri", "incapsula", "imperva",
	"adobeaemcloud", "mlycdn", "fpb.telia", "cachefly", "netdna", "bonedns",
	"instacdn", "lumen", "cloudns", "vsassets", "edgekey", "edgesuite",
	"akamaized", "akamai.net", "cdn", "trafficmanager",
}

var strongCNAMEKeywords = map[string]bool{
	"cloudfront": true, "fastly": true, "akamai": true, "cloudflare": true,
	"impervadns": true, "aaplimg": true, "azureedge": true, "cdn77": true,
	"keycdn": true, "stackpath": true, "limelight": true, "edgecast": true,
	"gcdn": true, "b-cdn": true, "bunnycdn": true, "sucuri": true,
	"incapsula": true, "imperva": true, "adobeaemcloud": true, "mlycdn": true,
	"cachefly": true, "netdna": true, "edgekey": true, "edgesuite": true,
	"akamaized": true, "akamai.net": true,
}

var weakCNAMEKeywords = map[string]bool{
	"trafficmanager": true, "cdn": true,
}

var headerCDNSignals = []struct {
	header  string
	keyword string
}{
	{"server", "cloudflare"}, {"server", "cloudfront"}, {"server", "fastly"},
	{"server", "akamai"}, {"server", "amazons3"}, {"server", "incapsula"},
	{"server", "imperva"}, {"server", "varnish"}, {"server", "nginx-plus"},
	{"cf-ray", ""}, {"x-served-by", ""}, {"x-cache", ""},
	{"x-cache-hits", ""}, {"x-amz-cf-pop", ""}, {"x-amz-cf-id", ""},
	{"x-cdn", ""}, {"x-iinfo", ""}, {"x-mly-id", ""}, {"x-mly-cache", ""},
	{"x-akamai-transformed", ""}, {"x-akamai-config-log-id", ""},
	{"via", "cloudfront"}, {"via", "varnish"}, {"via", "akamai"},
	{"via", "fastly"}, {"via", "imperva"}, {"via", "mly"},
}

var cdnBodySignals = []string{
	"_incapsula_resource", "incapsula incident id", "request unsuccessful. incapsula",
	"cf-browser-verification", "just a moment...", "attention required! | cloudflare",
	"access denied | ", "error 1020",
}

var cdnASNs = map[string]bool{
	"16509": true, "14618": true, "13335": true, "54113": true,
	"20940": true, "16625": true, "19551": true,
}

var cdnOrgKeywords = []string{
	"cloudflare", "fastly", "akamai", "amazon", "aws", "incapsula", "imperva",
	"cloudfront", "akamai technologies", "cdn", "edgecast", "verizon media",
	"bunny", "sucuri", "azure", "microsoft", "google", "alamy", "mly",
	"digital ocean", "digitalocean", "linode", "vultr",
}

var popularDomains = []string{
	"microsoft.com", "apple.com", "google.com", "cloudflare.com", "amazon.com",
	"speedtest.net", "fast.com", "github.com", "cloudfront.net", "akamai.com",
	"fastly.com", "amazonaws.com", "azure.com", "gstatic.com", "googleapis.com",
	"wikipedia.org", "ubuntu.com", "debian.org", "centos.org", "rockylinux.org",
	"cloudflareinsights.com", "apple-dns.net", "aaplimg.com", "cdn-apple.com", "download.prss.microsoft.com",
	"windows.com", "office.com", "live.com", "bing.com", "youtube.com",
	"facebook.com", "meta.com", "netflix.com", "steampowered.com", "steamstatic.com",
	"akamaized.net", "edgekey.net", "edgesuite.net", "cloudflare.net",
	"microsoft-ppe.com", "office365.com", "sharepoint.com", "skype.com",
	"whatsapp.com", "instagram.com", "twitter.com", "x.com", "tiktok.com",
	"discord.com", "discordapp.com", "telegram.org", "t.me",
}

type TLSInfo struct {
	Version           string   `json:"version"`
	ALPN              string   `json:"alpn"`
	Curve             string   `json:"curve"`
	CertDomains       []string `json:"cert_domains"`
	CertSANMatch      bool     `json:"cert_san_match"`
	CertIssuer        string   `json:"cert_issuer"`
	CertChainLength   int      `json:"cert_chain_length"`
	CertBytes         int      `json:"cert_bytes"`
	CertSignature     string   `json:"cert_signature"`
	CertPublicKey     string   `json:"cert_publickey"`
	CertExpiry        string   `json:"cert_expiry"`
	CertDaysRemaining int      `json:"cert_days_remaining"`
}

func (info TLSInfo) certDomain() string {
	if len(info.CertDomains) == 0 {
		return ""
	}
	return info.CertDomains[0]
}

type HTTPInfo struct {
	StatusCode     int               `json:"status_code"`
	Redirect       bool              `json:"redirect"`
	RedirectTarget string            `json:"redirect_target"`
	Server         string            `json:"server"`
	Headers        map[string]string `json:"headers"`
}

type NetworkInfo struct {
	IPs        []string `json:"ips"`
	ResolvedIP string   `json:"resolved_ip"`
	CNAMEChain []string `json:"cname_chain"`
	ASN        string   `json:"asn"`
	ASNOrg     string   `json:"asn_org"`
	Country    string   `json:"country"`
}

type CDNInfo struct {
	Level    string   `json:"level"`
	Evidence []string `json:"evidence"`
}

type Result struct {
	Origin           string      `json:"origin"`
	Feasible         bool        `json:"feasible"`
	Score            int         `json:"score"`
	Reasons          []string    `json:"reasons"`
	Warnings         []string    `json:"warnings"`
	TLS              TLSInfo     `json:"tls"`
	CDN              CDNInfo     `json:"cdn"`
	HTTP             HTTPInfo    `json:"http"`
	Network          NetworkInfo `json:"network"`
	HandshakeLatency float64     `json:"handshake_latency_ms"`
	PopularDomain    bool        `json:"popular_domain"`
	Error            string      `json:"error,omitempty"`
}

func loadPopularDomains(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var domains []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domains = append(domains, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return RemoveDuplicateStr(domains), nil
}

func isPopularDomain(origin string, list []string) bool {
	origin = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(origin), "."))
	for _, suffix := range list {
		suffix = strings.TrimPrefix(strings.ToLower(suffix), ".")
		if origin == suffix || strings.HasSuffix(origin, "."+suffix) {
			return true
		}
	}
	return false
}

func lookupCNAMEChain(domain string, resolver *cachedResolver) []string {
	var chain []string
	seen := map[string]bool{strings.ToLower(domain): true}
	current := domain
	for i := 0; i < 10; i++ {
		names := resolver.LookupCNAME(current)
		if names == "" {
			break
		}
		target := strings.TrimSuffix(strings.ToLower(names), ".")
		if target == "" || seen[target] || target == strings.ToLower(current) {
			break
		}
		seen[target] = true
		chain = append(chain, target)
		current = target
	}
	return chain
}

func formatASNQueryIP(ip net.IP) (string, string) {
	if ip4 := ip.To4(); ip4 != nil {
		parts := strings.Split(ip4.String(), ".")
		for left, right := 0, len(parts)-1; left < right; left, right = left+1, right-1 {
			parts[left], parts[right] = parts[right], parts[left]
		}
		return strings.Join(parts, ".") + ".origin.asn.cymru.com", "origin"
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return "", ""
	}
	var nibbles []string
	for _, b := range ip16 {
		nibbles = append(nibbles, fmt.Sprintf("%x", b>>4), fmt.Sprintf("%x", b&0x0f))
	}
	for left, right := 0, len(nibbles)-1; left < right; left, right = left+1, right-1 {
		nibbles[left], nibbles[right] = nibbles[right], nibbles[left]
	}
	return strings.Join(nibbles, ".") + ".origin6.asn.cymru.com", "origin6"
}

func lookupASN(ip net.IP, resolver *cachedResolver, asnDB *ASNDB) (string, string) {
	if ip == nil {
		return "", ""
	}
	if asnDB != nil {
		if asn, org := asnDB.Lookup(ip); asn != "" {
			return asn, org
		}
	}
	name, _ := formatASNQueryIP(ip)
	if name == "" {
		return "", ""
	}
	txts := resolver.LookupTXT(name)
	if len(txts) == 0 {
		return "", ""
	}
	for _, txt := range txts {
		if asn, org := parseCymruASNRecord(txt); asn != "" {
			if org == "" {
				org = lookupCymruASNOrg(asn, resolver)
			}
			return asn, org
		}
	}
	return "", ""
}

func lookupCymruASNOrg(asn string, resolver *cachedResolver) string {
	number := strings.TrimPrefix(strings.ToUpper(asn), "AS")
	if number == "" {
		return ""
	}
	for _, txt := range resolver.LookupTXT("AS" + number + ".asn.cymru.com") {
		fields := strings.Split(txt, "|")
		if len(fields) < 5 || strings.TrimSpace(fields[0]) != number {
			continue
		}
		org := strings.TrimSpace(strings.Join(fields[4:], "|"))
		if org != "" && !isDateOnly(org) {
			return org
		}
	}
	return ""
}

func parseCymruASNRecord(txt string) (string, string) {
	fields := strings.Split(txt, "|")
	if len(fields) < 2 {
		return "", ""
	}
	asn := strings.TrimSpace(fields[0])
	if _, err := strconv.Atoi(asn); err != nil {
		return "", ""
	}
	// Extended origin records end with the AS name. Ordinary origin records
	// end at the allocation date, while AS lookup records have five fields.
	if len(fields) >= 7 {
		org := strings.TrimSpace(strings.Join(fields[6:], "|"))
		if !isDateOnly(org) {
			return "AS" + asn, org
		}
	} else if len(fields) == 5 && len(strings.TrimSpace(fields[1])) == 2 {
		org := strings.TrimSpace(strings.Join(fields[4:], "|"))
		if !isDateOnly(org) {
			return "AS" + asn, org
		}
	}
	return "AS" + asn, ""
}

func isDateOnly(value string) bool {
	if len(value) != 10 {
		return false
	}
	for i := 0; i < 10; i++ {
		if i == 4 || i == 7 {
			if value[i] != '-' {
				return false
			}
			continue
		}
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func isKnownCDNASN(asn, org string) bool {
	num := strings.TrimPrefix(strings.ToUpper(asn), "AS")
	if _, ok := cdnASNs[num]; ok {
		return true
	}
	lower := strings.ToLower(org)
	for _, keyword := range cdnOrgKeywords {
		if strings.Contains(lower, keyword) {
			return true
		}
	}
	return false
}

func detectCNAMEEvidence(chain []string) ([]string, string) {
	var strongEvidence []string
	var weakEvidence []string
	for _, name := range chain {
		lower := strings.ToLower(name)
		strongKeyword := ""
		weakKeyword := ""
		for _, keyword := range cnameCDNSignals {
			if strings.Contains(lower, keyword) {
				if strongCNAMEKeywords[keyword] && !weakCNAMEKeywords[keyword] {
					strongKeyword = keyword
				} else if weakKeyword == "" {
					weakKeyword = keyword
				}
			}
		}
		if strongKeyword != "" {
			strongEvidence = append(strongEvidence, "CNAME "+name+" matches "+strongKeyword)
		} else if weakKeyword != "" && len(weakEvidence) == 0 {
			weakEvidence = append(weakEvidence, "CNAME "+name+" matches "+weakKeyword)
		}
	}
	if len(strongEvidence) > 0 {
		return RemoveDuplicateStr(append(strongEvidence, weakEvidence...)), cdnConfirmed
	}
	return weakEvidence, cdnNone
}

func detectHeaderEvidence(headers map[string]string) ([]string, string) {
	var evidence []string
	level := cdnNone
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		lowerKey := strings.ToLower(key)
		value := strings.ToLower(headers[key])
		for _, rule := range headerCDNSignals {
			if lowerKey != rule.header {
				continue
			}
			if rule.keyword != "" && !strings.Contains(value, rule.keyword) {
				continue
			}
			evidence = append(evidence, "HTTP header "+key+": "+truncateEvidence(headers[key]))
			if lowerKey != "x-cache" || strings.Contains(value, "cloudfront") {
				level = cdnConfirmed
			} else if level == cdnNone {
				level = cdnSuspected
			}
			break
		}
	}
	return evidence, level
}

func detectBodyEvidence(body string) ([]string, string) {
	lower := strings.ToLower(body)
	for _, keyword := range cdnBodySignals {
		if strings.Contains(lower, keyword) {
			return []string{"HTTP body contains " + keyword}, cdnConfirmed
		}
	}
	return nil, cdnNone
}

func truncateEvidence(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	if len(parts) >= 3 && (parts[len(parts)-2] == "com" || parts[len(parts)-2] == "org" || parts[len(parts)-2] == "net" || parts[len(parts)-2] == "edu" || parts[len(parts)-2] == "gov" || parts[len(parts)-2] == "co") && len(parts[len(parts)-1]) == 2 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func detectCertDomainEvidence(origin, certDomain string) []string {
	origin = strings.ToLower(strings.TrimSuffix(origin, "."))
	originBase := registrableDomain(origin)
	certBase := registrableDomain(strings.TrimPrefix(certDomain, "*."))
	if originBase == "" || certDomain == "" || originBase == certBase {
		return nil
	}
	return []string{"certificate domain " + certDomain + " differs from target " + origin}
}

func evaluateCDN(origin, certDomain string, chain []string, headers map[string]string, body string, asn, asnOrg string) CDNInfo {
	evidence, level := detectCNAMEEvidence(chain)
	strongSignals := level == cdnConfirmed
	weakSignals := 0
	if len(evidence) > 0 && level == cdnNone {
		weakSignals++
	}
	headerEvidence, headerLevel := detectHeaderEvidence(headers)
	evidence = append(evidence, headerEvidence...)
	if headerLevel == cdnConfirmed {
		strongSignals = true
	} else if headerLevel == cdnSuspected {
		weakSignals++
	}
	level = maxCDNLevel(level, headerLevel)
	bodyEvidence, bodyLevel := detectBodyEvidence(body)
	evidence = append(evidence, bodyEvidence...)
	if bodyLevel == cdnConfirmed {
		strongSignals = true
	}
	level = maxCDNLevel(level, bodyLevel)
	certEvidence := detectCertDomainEvidence(origin, certDomain)
	evidence = append(evidence, certEvidence...)
	if len(certEvidence) > 0 {
		strongSignals = true
		level = maxCDNLevel(level, cdnConfirmed)
	}
	if isKnownCDNASN(asn, asnOrg) {
		evidence = append(evidence, "ASN "+asn+" ("+asnOrg+") belongs to a known CDN/network provider")
		strongSignals = true
		level = maxCDNLevel(level, cdnConfirmed)
	}
	if !strongSignals && weakSignals >= 2 {
		level = cdnSuspected
	} else if !strongSignals {
		level = cdnNone
	}
	evidence = RemoveDuplicateStr(evidence)
	return CDNInfo{Level: level, Evidence: evidence}
}

func maxCDNLevel(a, b string) string {
	rank := map[string]int{cdnNone: 0, cdnSuspected: 1, cdnConfirmed: 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func certMatchesOrigin(origin string, cert *x509.Certificate) bool {
	origin = strings.ToLower(strings.TrimSuffix(origin, "."))
	if origin == "" || cert == nil {
		return false
	}
	for _, name := range cert.DNSNames {
		lower := strings.ToLower(name)
		if matchHostname(origin, lower) {
			return true
		}
	}
	if cert.Subject.CommonName != "" && matchHostname(origin, strings.ToLower(cert.Subject.CommonName)) {
		return true
	}
	return false
}

func matchHostname(hostname, pattern string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	hostname = strings.TrimSuffix(strings.ToLower(hostname), ".")
	if pattern == hostname {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:]
	if !strings.HasSuffix(hostname, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(hostname, suffix)
	return prefix != "" && !strings.Contains(prefix, ".")
}

func extractTLSInfo(origin string, state tls.ConnectionState) TLSInfo {
	info := TLSInfo{
		Version:         tls.VersionName(state.Version),
		ALPN:            state.NegotiatedProtocol,
		Curve:           state.CurveID.String(),
		CertChainLength: len(state.PeerCertificates),
		CertDomains:     []string{},
	}
	if len(state.PeerCertificates) == 0 {
		return info
	}
	leaf := state.PeerCertificates[0]
	for _, cert := range state.PeerCertificates {
		info.CertBytes += len(cert.Raw)
		if len(cert.DNSNames) > 0 {
			leaf = cert
		}
	}
	info.CertDomains = append(info.CertDomains, leaf.DNSNames...)
	if leaf.Subject.CommonName != "" {
		info.CertDomains = append([]string{leaf.Subject.CommonName}, info.CertDomains...)
	}
	info.CertIssuer = strings.Join(leaf.Issuer.Organization, " | ")
	info.CertSignature = leaf.SignatureAlgorithm.String()
	info.CertPublicKey = leaf.PublicKeyAlgorithm.String()
	info.CertExpiry = leaf.NotAfter.UTC().Format(time.RFC3339)
	info.CertDaysRemaining = int(time.Until(leaf.NotAfter).Hours() / 24)
	info.CertSANMatch = certMatchesOrigin(origin, leaf)
	return info
}

func inspectHTTP(origin string, hostPort string, client *http.Client) (HTTPInfo, string) {
	info := HTTPInfo{Headers: map[string]string{}}
	req, err := http.NewRequest(http.MethodGet, "https://"+hostPort+"/", nil)
	if err != nil {
		return info, ""
	}
	req.Host = origin
	req.Header.Set("User-Agent", "RealiTLScanner/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return info, ""
	}
	defer resp.Body.Close()
	info.StatusCode = resp.StatusCode
	info.Server = resp.Header.Get("Server")
	info.Redirect = resp.StatusCode >= 300 && resp.StatusCode < 400
	if info.Redirect {
		info.RedirectTarget = resp.Header.Get("Location")
	}
	for key, values := range resp.Header {
		lowerKey := strings.ToLower(key)
		if !isCDNEvidenceHeader(lowerKey) || len(values) == 0 {
			continue
		}
		info.Headers[lowerKey] = strings.Join(values, "; ")
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return info, string(body)
}

func isCDNEvidenceHeader(key string) bool {
	for _, rule := range headerCDNSignals {
		if key == rule.header {
			return true
		}
	}
	return false
}

func evaluateResult(result Result) Result {
	result.Reasons = []string{}
	result.Warnings = []string{}
	result.Feasible = true
	score := 100

	if result.TLS.Version != "TLS 1.3" {
		result.Feasible = false
		result.Reasons = append(result.Reasons, "TLS version is "+result.TLS.Version+", requires TLS 1.3")
		score -= 40
	}
	if result.TLS.ALPN != "h2" {
		result.Feasible = false
		alpn := result.TLS.ALPN
		if alpn == "" {
			alpn = "none"
		}
		result.Reasons = append(result.Reasons, "ALPN is "+alpn+", requires h2")
		score -= 30
	}
	if !result.TLS.CertSANMatch {
		result.Feasible = false
		result.Reasons = append(result.Reasons, "certificate does not match SNI "+result.Origin)
		score -= 25
	}
	if result.TLS.CertDaysRemaining < 0 {
		result.Feasible = false
		result.Reasons = append(result.Reasons, "certificate expired")
		score -= 25
	} else if result.TLS.CertDaysRemaining <= 30 {
		result.Reasons = append(result.Reasons, fmt.Sprintf("certificate expires in %d days", result.TLS.CertDaysRemaining))
		score -= 10
	}

	switch result.CDN.Level {
	case cdnConfirmed:
		score -= 35
		result.Reasons = append(result.Reasons, "CDN confirmed: "+firstEvidence(result.CDN.Evidence)+" (fallback abuse risk)")
	case cdnSuspected:
		score -= 15
		result.Reasons = append(result.Reasons, "CDN suspected: "+firstEvidence(result.CDN.Evidence))
	}

	if result.HTTP.Redirect {
		target := result.HTTP.RedirectTarget
		if isSameSiteRedirect(result.Origin, target) {
			score -= 5
			result.Reasons = append(result.Reasons, "same-site redirect to "+target)
		} else {
			score -= 20
			result.Reasons = append(result.Reasons, "cross-site redirect to "+target)
		}
	}
	if result.HTTP.StatusCode == 403 || result.HTTP.StatusCode == 404 {
		result.Reasons = append(result.Reasons, fmt.Sprintf("HTTP status %d (common on download CDNs, informational)", result.HTTP.StatusCode))
	}
	if result.PopularDomain {
		result.Warnings = append(result.Warnings, "popular REALITY tutorial domain; fallback abuse risk")
	}
	if len(result.Reasons) == 0 {
		result.Reasons = append(result.Reasons, "TLS 1.3/h2 and certificate checks passed")
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	result.Score = score
	return result
}

func firstEvidence(evidence []string) string {
	if len(evidence) == 0 {
		return "multiple signals"
	}
	return evidence[0]
}

func isSameSiteRedirect(origin, target string) bool {
	if target == "" {
		return false
	}
	parsed, err := urlpkg.Parse(target)
	if err != nil || parsed.Hostname() == "" {
		return true
	}
	return registrableDomain(parsed.Hostname()) == registrableDomain(origin)
}

func (r Result) CSVRow() string {
	certDomain := ""
	if len(r.TLS.CertDomains) > 0 {
		certDomain = r.TLS.CertDomains[0]
	}
	fields := []string{
		r.Network.ResolvedIP,
		r.Origin,
		r.TLS.Version,
		r.TLS.ALPN,
		r.TLS.Curve,
		strconv.Itoa(r.TLS.CertBytes) + "(certs count: " + strconv.Itoa(r.TLS.CertChainLength) + ")",
		r.TLS.CertSignature,
		r.TLS.CertPublicKey,
		certDomain,
		quoteCSV(r.TLS.CertIssuer),
		r.Network.Country,
		strconv.FormatBool(r.Feasible),
		strconv.Itoa(r.Score),
		quoteCSV(strings.Join(r.Reasons, " | ")),
		quoteCSV(strings.Join(r.Warnings, " | ")),
		r.CDN.Level,
		quoteCSV(strings.Join(r.CDN.Evidence, " | ")),
		strconv.Itoa(r.HTTP.StatusCode),
		strconv.FormatBool(r.HTTP.Redirect),
		quoteCSV(r.HTTP.RedirectTarget),
		quoteCSV(r.HTTP.Server),
		r.TLS.CertExpiry,
		strconv.Itoa(r.TLS.CertDaysRemaining),
		strconv.FormatFloat(r.HandshakeLatency, 'f', 2, 64),
		quoteCSV(strings.Join(r.Network.CNAMEChain, " -> ")),
		quoteCSV(r.Network.ASN),
		quoteCSV(r.Network.ASNOrg),
		quoteCSV(strings.Join(r.Network.IPs, " | ")),
		strconv.FormatBool(r.PopularDomain),
	}
	return strings.Join(fields, ",") + "\n"
}

const CSVHeader = "IP,ORIGIN,TLS,ALPN,CURVE,CERT_LENGTH,CERT_SIGNATURE,CERT_PUBLICKEY,CERT_DOMAIN,CERT_ISSUER,GEO_CODE," +
	"FEASIBLE,SCORE,REASONS,WARNINGS,CDN,CDN_EVIDENCE,HTTP_STATUS,HTTP_REDIRECT,HTTP_REDIRECT_TARGET,HTTP_SERVER," +
	"CERT_EXPIRY,CERT_DAYS_REMAINING,HANDSHAKE_MS,CNAME_CHAIN,ASN,ASN_ORG,RESOLVED_IPS,POPULAR_DOMAIN\n"

func quoteCSV(value string) string {
	if value == "" {
		return ""
	}
	if strings.ContainsAny(value, ",\"\n\r") {
		return "\"" + strings.ReplaceAll(value, "\"", "\"\"") + "\""
	}
	return value
}

func writeJSON(w io.Writer, results []Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}
