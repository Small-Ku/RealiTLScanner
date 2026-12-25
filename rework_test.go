package main

import (
	"encoding/json"
	"testing"
)

func TestParseCymruASNOrg(t *testing.T) {
	cases := []struct {
		txt string
		asn string
		org string
	}{
		{"4538 | 218.199.48.0/20 | CN | apnic | 2002-01-21", "AS4538", ""},
		{"19551 | US | arin | 2011-01-12 | INCAPSULA - Incapsula Inc, US", "AS19551", "INCAPSULA - Incapsula Inc, US"},
		{"54113 | US | arin | 2011-10-04 | FASTLY - Fastly, Inc., US", "AS54113", "FASTLY - Fastly, Inc., US"},
	}
	for _, tc := range cases {
		asn, org := parseCymruASNRecord(tc.txt)
		if asn != tc.asn || org != tc.org {
			t.Fatalf("parseCymruASNRecord(%q) = (%q, %q), want (%q, %q)", tc.txt, asn, org, tc.asn, tc.org)
		}
	}
	if isKnownCDNASN("AS4538", "") {
		t.Fatal("date-only ASN record must not be misread as a CDN org")
	}
	if !isKnownCDNASN("AS19551", "INCAPSULA - Incapsula Inc, US") {
		t.Fatal("expected CDN org match")
	}
}

func TestWeakCNAMESignalNeedsCorroboration(t *testing.T) {
	evidence, level := detectCNAMEEvidence([]string{"titech-www-top.trafficmanager.net", "g-www.jim.titech.ac.jp"})
	if level != cdnNone {
		t.Fatalf("trafficmanager alone must not be suspected: level=%s evidence=%v", level, evidence)
	}
	cdn := evaluateCDN("www.titech.ac.jp", "www.titech.ac.jp",
		[]string{"titech-www-top.trafficmanager.net"},
		map[string]string{"server": "Apache"}, "", "AS9367", "")
	if cdn.Level != cdnNone {
		t.Fatalf("trafficmanager alone with clean signals: %+v", cdn)
	}
	corroborated := evaluateCDN("www.titech.ac.jp", "www.titech.ac.jp",
		[]string{"titech-www-top.trafficmanager.net"},
		map[string]string{"x-served-by": "cache-hkg-1-HKG"}, "", "AS9367", "")
	if corroborated.Level != cdnConfirmed {
		t.Fatalf("weak CNAME plus header evidence should confirm: %+v", corroborated)
	}
	weakCorroborated := evaluateCDN("www.titech.ac.jp", "www.titech.ac.jp",
		[]string{"titech-www-top.trafficmanager.net"},
		map[string]string{"x-cache": "HIT"}, "", "AS9367", "")
	if weakCorroborated.Level != cdnSuspected {
		t.Fatalf("two weak signals should be suspected: %+v", weakCorroborated)
	}
	weakHeaderAlone := evaluateCDN("www.titech.ac.jp", "www.titech.ac.jp", nil,
		map[string]string{"x-cache": "HIT"}, "", "AS9367", "")
	if weakHeaderAlone.Level != cdnNone {
		t.Fatalf("one weak header alone must not be suspected: %+v", weakHeaderAlone)
	}
}

func TestJSONLatencyIsNumericAndHeadersFiltered(t *testing.T) {
	result := evaluateResult(Result{
		Origin: "hkust.edu.hk",
		TLS: TLSInfo{
			Version: "TLS 1.3", ALPN: "h2",
			CertDomains: []string{"hkust.edu.hk"}, CertSANMatch: true, CertDaysRemaining: 60,
		},
		HTTP: HTTPInfo{
			StatusCode: 200,
			Headers:    map[string]string{"x-cache": "HIT", "server": "nginx"},
		},
		HandshakeLatency: 12.34,
	})
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	latency, ok := decoded["handshake_latency_ms"].(float64)
	if !ok || latency != 12.34 {
		t.Fatalf("handshake_latency_ms must be numeric: %v", decoded["handshake_latency_ms"])
	}
	headers := decoded["http"].(map[string]any)["headers"].(map[string]any)
	if _, exists := headers["set-cookie"]; exists {
		t.Fatalf("set-cookie leaked into headers: %v", headers)
	}
	if headers["x-cache"] != "HIT" {
		t.Fatalf("CDN evidence header missing: %v", headers)
	}
}

func TestIsCDNEvidenceHeader(t *testing.T) {
	if !isCDNEvidenceHeader("x-served-by") || isCDNEvidenceHeader("set-cookie") || isCDNEvidenceHeader("authorization") {
		t.Fatal("header filter incorrect")
	}
}
