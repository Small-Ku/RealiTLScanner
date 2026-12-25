package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvaluateScoreHardFailures(t *testing.T) {
	good := Result{
		Origin: "hkust.edu.hk",
		TLS: TLSInfo{
			Version:           "TLS 1.3",
			ALPN:              "h2",
			CertDomains:       []string{"hkust.edu.hk"},
			CertSANMatch:      true,
			CertDaysRemaining: 90,
		},
	}
	got := evaluateResult(good)
	if !got.Feasible || got.Score != 100 {
		t.Fatalf("expected feasible=100, got feasible=%v score=%d", got.Feasible, got.Score)
	}

	http11 := good
	http11.TLS.ALPN = "http/1.1"
	got = evaluateResult(http11)
	if got.Feasible || got.Score != 70 || !strings.Contains(strings.Join(got.Reasons, " "), "ALPN") {
		t.Fatalf("http/1.1: feasible=%v score=%d reasons=%v", got.Feasible, got.Score, got.Reasons)
	}

	tls12 := good
	tls12.TLS.Version = "TLS 1.2"
	got = evaluateResult(tls12)
	if got.Feasible || got.Score != 60 {
		t.Fatalf("TLS 1.2: feasible=%v score=%d", got.Feasible, got.Score)
	}

	badSAN := good
	badSAN.TLS.CertSANMatch = false
	got = evaluateResult(badSAN)
	if got.Feasible || got.Score != 75 {
		t.Fatalf("bad SAN: feasible=%v score=%d", got.Feasible, got.Score)
	}

	expired := good
	expired.TLS.CertDaysRemaining = -1
	got = evaluateResult(expired)
	if got.Feasible || got.Score != 75 {
		t.Fatalf("expired: feasible=%v score=%d", got.Feasible, got.Score)
	}

	expiring := good
	expiring.TLS.CertDaysRemaining = 10
	got = evaluateResult(expiring)
	if !got.Feasible || got.Score != 90 {
		t.Fatalf("expiring soon: feasible=%v score=%d", got.Feasible, got.Score)
	}
}

func TestEvaluateScoreCDNLevels(t *testing.T) {
	base := Result{
		Origin: "www.cityu.edu.hk",
		TLS: TLSInfo{
			Version:           "TLS 1.3",
			ALPN:              "h2",
			CertDomains:       []string{"imperva.com"},
			CertSANMatch:      true,
			CertDaysRemaining: 60,
		},
	}
	confirmed := base
	confirmed.CDN = CDNInfo{Level: cdnConfirmed, Evidence: []string{"CNAME x.ng.impervadns.net matches impervadns"}}
	got := evaluateResult(confirmed)
	if !got.Feasible || got.Score != 65 {
		t.Fatalf("confirmed CDN: feasible=%v score=%d", got.Feasible, got.Score)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "fallback abuse risk") {
		t.Fatalf("expected fallback abuse risk reason: %v", got.Reasons)
	}

	suspected := base
	suspected.CDN = CDNInfo{Level: cdnSuspected, Evidence: []string{"CNAME a.trafficmanager.net matches trafficmanager"}}
	got = evaluateResult(suspected)
	if !got.Feasible || got.Score != 85 {
		t.Fatalf("suspected CDN: feasible=%v score=%d", got.Feasible, got.Score)
	}
}

func TestEvaluateScoreRedirectsAndStatus(t *testing.T) {
	base := Result{
		Origin: "example.edu",
		TLS: TLSInfo{
			Version:           "TLS 1.3",
			ALPN:              "h2",
			CertDomains:       []string{"example.edu"},
			CertSANMatch:      true,
			CertDaysRemaining: 60,
		},
	}
	sameSite := base
	sameSite.HTTP = HTTPInfo{StatusCode: 301, Redirect: true, RedirectTarget: "https://www.example.edu/"}
	got := evaluateResult(sameSite)
	if got.Score != 95 {
		t.Fatalf("same-site redirect score=%d", got.Score)
	}

	crossSite := base
	crossSite.HTTP = HTTPInfo{StatusCode: 302, Redirect: true, RedirectTarget: "https://other.example.net/"}
	got = evaluateResult(crossSite)
	if got.Score != 80 {
		t.Fatalf("cross-site redirect score=%d", got.Score)
	}

	notFound := base
	notFound.HTTP = HTTPInfo{StatusCode: 404}
	got = evaluateResult(notFound)
	if !got.Feasible || got.Score != 100 {
		t.Fatalf("HTTP 404 should be informational only: feasible=%v score=%d", got.Feasible, got.Score)
	}
}

func TestScoreClampedAndHardFailureNotFeasible(t *testing.T) {
	bad := Result{
		Origin: "updates.cdn-apple.com",
		TLS: TLSInfo{
			Version:           "TLS 1.3",
			ALPN:              "http/1.1",
			CertDaysRemaining: -2,
			CertSANMatch:      false,
		},
		CDN: CDNInfo{Level: cdnConfirmed, Evidence: []string{"CNAME a.aaplimg.com matches aaplimg"}},
		HTTP: HTTPInfo{
			StatusCode:     302,
			Redirect:       true,
			RedirectTarget: "https://other.example.com/",
		},
	}
	got := evaluateResult(bad)
	if got.Feasible || got.Score < 0 || got.Score > 100 {
		t.Fatalf("feasible=%v score=%d", got.Feasible, got.Score)
	}
}

func TestCDNDetectionSignals(t *testing.T) {
	evidence, level := detectCNAMEEvidence([]string{"titech-www-top.trafficmanager.net", "g-www.jim.titech.ac.jp"})
	if level != cdnNone || len(evidence) != 1 {
		t.Fatalf("trafficmanager alone: level=%s evidence=%v", level, evidence)
	}
	evidence, level = detectCNAMEEvidence([]string{"lvxy9hm.ng.impervadns.net"})
	if level != cdnConfirmed || !strings.Contains(evidence[0], "impervadns") {
		t.Fatalf("impervadns: level=%s evidence=%v", level, evidence)
	}
	evidence, level = detectCNAMEEvidence([]string{"sundry-star-net-geo.trafficmanager.net", "download.prss.microsoft.com.akamaized.net", "a308.dscd.akamai.net"})
	if level != cdnConfirmed || len(evidence) != 3 {
		t.Fatalf("weak+strong CNAME evidence: level=%s evidence=%v", level, evidence)
	}
	joined := strings.Join(evidence, " | ")
	if !strings.Contains(joined, "akamai.net") || !strings.Contains(joined, "trafficmanager") {
		t.Fatalf("expected both weak and strong CNAME evidence: %v", evidence)
	}

	evidence, level = detectHeaderEvidence(map[string]string{
		"x-served-by": "cache-hkg-vhhh8650082-HKG",
		"x-cache":     "HIT",
	})
	if level != cdnConfirmed || len(evidence) == 0 {
		t.Fatalf("fastly headers: level=%s evidence=%v", level, evidence)
	}

	evidence, level = detectHeaderEvidence(map[string]string{
		"via": "1.1 abc.cloudfront.net (CloudFront), 1.1 varnish",
	})
	if level != cdnConfirmed || len(evidence) == 0 {
		t.Fatalf("cloudfront via: level=%s evidence=%v", level, evidence)
	}

	evidence, level = detectBodyEvidence("<iframe src=\"/_Incapsula_Resource?x=1\">Request unsuccessful. Incapsula incident ID: 123</iframe>")
	if level != cdnConfirmed || len(evidence) == 0 {
		t.Fatalf("incapsula body: level=%s evidence=%v", level, evidence)
	}

	certEvidence := detectCertDomainEvidence("www.cityu.edu.hk", "imperva.com")
	if len(certEvidence) != 1 {
		t.Fatalf("imperva cert: %v", certEvidence)
	}
	if len(detectCertDomainEvidence("hkust.edu.hk", "*.hkust.edu.hk")) != 0 {
		t.Fatal("matching certificate CN should not be flagged")
	}

	cdn := evaluateCDN("www.cityu.edu.hk", "imperva.com",
		[]string{"lvxy9hm.ng.impervadns.net"}, map[string]string{"x-iinfo": "52-1"}, "", "AS19551", "Incapsula")
	if cdn.Level != cdnConfirmed || len(cdn.Evidence) < 2 {
		t.Fatalf("combined CDN: %+v", cdn)
	}
	if !isKnownCDNASN("AS19551", "2015-01-15") || isKnownCDNASN("AS3363", "1990-09-07") {
		t.Fatal("ASN classification failed")
	}
}

func TestCertMatchingAndTLSInfo(t *testing.T) {
	cert := &x509.Certificate{
		DNSNames: []string{"*.example.edu"},
		NotAfter: time.Now().Add(45 * 24 * time.Hour),
	}
	if !certMatchesOrigin("www.example.edu", cert) {
		t.Fatal("wildcard SAN should match")
	}
	if certMatchesOrigin("a.b.example.edu", cert) {
		t.Fatal("wildcard SAN should not match multi-label subdomain")
	}
	state := tls.ConnectionState{
		Version:            tls.VersionTLS13,
		NegotiatedProtocol: "h2",
		PeerCertificates: []*x509.Certificate{{
			Subject:  pkix.Name{CommonName: "imperva.com"},
			DNSNames: []string{"imperva.com", "*.cityu.edu.hk"},
			NotAfter: time.Now().Add(30 * 24 * time.Hour),
		}},
	}
	info := extractTLSInfo("www.cityu.edu.hk", state)
	if info.certDomain() != "imperva.com" || !info.CertSANMatch || info.CertDaysRemaining < 29 {
		t.Fatalf("unexpected TLSInfo: %+v", info)
	}
}

func TestPopularDomainListOverride(t *testing.T) {
	if !isPopularDomain("updates.cdn-apple.com", popularDomains) || !isPopularDomain("software.download.prss.microsoft.com", popularDomains) {
		t.Fatal("expected popular domain hit")
	}
	if isPopularDomain("hkust.edu.hk", popularDomains) {
		t.Fatal("unexpected popular domain hit")
	}
	path := filepath.Join(t.TempDir(), "popular.txt")
	if err := os.WriteFile(path, []byte("# comment\nhkust.edu.hk\n"), 0644); err != nil {
		t.Fatal(err)
	}
	list, err := loadPopularDomains(path)
	if err != nil || len(list) != 1 {
		t.Fatalf("loadPopularDomains: list=%v err=%v", list, err)
	}
	if !isPopularDomain("www.hkust.edu.hk", list) || isPopularDomain("updates.cdn-apple.com", list) {
		t.Fatal("override list not honored")
	}
}

func TestASNQueryFormatAndParsing(t *testing.T) {
	name, kind := formatASNQueryIP(net.ParseIP("45.60.199.218"))
	if name != "218.199.60.45.origin.asn.cymru.com" || kind != "origin" {
		t.Fatalf("v4 query: %s %s", name, kind)
	}
	name, kind = formatASNQueryIP(net.ParseIP("2001:db8::1"))
	if name != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com" || kind != "origin6" {
		t.Fatalf("v6 query: %s %s", name, kind)
	}
}

func TestCSVAndJSONOutput(t *testing.T) {
	result := evaluateResult(Result{
		Origin: "www.hku.hk",
		TLS: TLSInfo{
			Version: "TLS 1.3", ALPN: "h2", Curve: "X25519MLKEM768",
			CertDomains: []string{"www.hku.hk"}, CertIssuer: "Let's Encrypt, Inc",
			CertSANMatch: true, CertDaysRemaining: 40, CertChainLength: 3, CertBytes: 4000,
		},
		CDN:     CDNInfo{Level: cdnConfirmed, Evidence: []string{"CNAME a.fastly.net matches fastly", "header, with comma"}},
		HTTP:    HTTPInfo{StatusCode: 200},
		Network: NetworkInfo{ResolvedIP: "140.248.167.10", Country: "N/A", ASN: "AS54113", ASNOrg: "Fastly"},
	})
	row := result.CSVRow()
	if !strings.HasPrefix(row, "140.248.167.10,www.hku.hk,TLS 1.3,h2,") {
		t.Fatalf("CSV prefix changed: %s", row)
	}
	if !strings.Contains(row, `"Let's Encrypt, Inc"`) || !strings.Contains(row, `"CNAME a.fastly.net matches fastly | header, with comma"`) {
		t.Fatalf("CSV quoting failed: %s", row)
	}
	parsed, err := csv.NewReader(strings.NewReader(row)).Read()
	if err != nil {
		t.Fatal(err)
	}
	fieldCount := len(parsed)
	headerCount := len(strings.Split(strings.TrimSuffix(CSVHeader, "\n"), ","))
	if fieldCount != headerCount {
		t.Fatalf("CSV columns: header=%d row=%d", headerCount, fieldCount)
	}
	var buf bytes.Buffer
	if err := writeJSON(&buf, []Result{result}); err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 1 || decoded[0]["feasible"] != true || decoded[0]["cdn"].(map[string]any)["level"] != cdnConfirmed {
		t.Fatalf("unexpected JSON: %s", buf.String())
	}
}
