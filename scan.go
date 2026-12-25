package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"sort"
	"strconv"
	"time"
)

type ScanConfig struct {
	Port           int
	Timeout        int
	Repeat         int
	ASNDB          *ASNDB
	PopularDomains []string
	Resolver       *cachedResolver
}

func ScanTarget(host Host, cfg ScanConfig) Result {
	result := Result{
		Origin:   host.Origin,
		Reasons:  []string{},
		Warnings: []string{},
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = newCachedResolver()
	}
	scanTimeout := time.Duration(cfg.Timeout) * time.Second
	if cfg.Timeout <= 0 {
		scanTimeout = 10 * time.Second
	}
	repeat := cfg.Repeat
	if repeat < 1 {
		repeat = 1
	}

	if host.Type == HostTypeDomain {
		result.Network.CNAMEChain = lookupCNAMEChain(host.Origin, resolver)
		ips := resolver.LookupIPAddr(host.Origin)
		if len(ips) == 0 {
			result.Feasible = false
			result.Score = 0
			result.Reasons = append(result.Reasons, "DNS lookup failed for "+host.Origin)
			return result
		}
		for _, entry := range ips {
			ip := entry.IP
			if ip.To4() == nil && !enableIPv6 {
				continue
			}
			result.Network.IPs = append(result.Network.IPs, ip.String())
		}
		if len(result.Network.IPs) == 0 {
			result.Feasible = false
			result.Score = 0
			result.Reasons = append(result.Reasons, "no usable IP found")
			return result
		}
		host.IP = net.ParseIP(result.Network.IPs[0])
	}
	if host.IP == nil {
		result.Feasible = false
		result.Score = 0
		result.Reasons = append(result.Reasons, "no target IP")
		return result
	}
	result.Network.ResolvedIP = host.IP.String()
	if len(result.Network.IPs) == 0 {
		result.Network.IPs = []string{host.IP.String()}
	}
	result.Network.Country = geo.GetGeo(host.IP)
	result.Network.ASN, result.Network.ASNOrg = lookupASN(host.IP, resolver, cfg.ASNDB)
	result.PopularDomain = isPopularDomain(host.Origin, cfg.PopularDomains)

	hostPort := net.JoinHostPort(host.IP.String(), strconv.Itoa(cfg.Port))
	sni := ""
	if host.Type == HostTypeDomain {
		sni = host.Origin
	}
	var handshakeTimes []float64
	var lastState tls.ConnectionState
	for attempt := 0; attempt < repeat; attempt++ {
		conn, err := net.DialTimeout("tcp", hostPort, scanTimeout)
		if err != nil {
			result.Feasible = false
			result.Score = 0
			result.Reasons = append(result.Reasons, "dial failed: "+err.Error())
			result.Error = err.Error()
			return result
		}
		if err := conn.SetDeadline(time.Now().Add(scanTimeout)); err != nil {
			conn.Close()
			result.Feasible = false
			result.Score = 0
			result.Reasons = append(result.Reasons, "set deadline failed: "+err.Error())
			return result
		}
		tlsCfg := &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
			CurvePreferences:   []tls.CurveID{tls.X25519, tls.X25519MLKEM768},
			ServerName:         sni,
		}
		c := tls.Client(conn, tlsCfg)
		start := time.Now()
		err = c.Handshake()
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			conn.Close()
			result.Feasible = false
			result.Score = 0
			result.Reasons = append(result.Reasons, "TLS handshake failed: "+err.Error())
			result.Error = err.Error()
			return result
		}
		handshakeTimes = append(handshakeTimes, elapsed)
		lastState = c.ConnectionState()
		c.Close()
	}
	sort.Float64s(handshakeTimes)
	median := handshakeTimes[len(handshakeTimes)/2]
	if len(handshakeTimes)%2 == 0 {
		median = (handshakeTimes[len(handshakeTimes)/2-1] + handshakeTimes[len(handshakeTimes)/2]) / 2
	}
	result.HandshakeLatency = strconv.FormatFloat(median, 'f', 2, 64)
	result.TLS = extractTLSInfo(host.Origin, lastState)

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
			ServerName:         sni,
		},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
	}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   scanTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()
	httpInfo, body := inspectHTTP(host.Origin, hostPort, httpClient)
	result.HTTP = httpInfo
	result.CDN = evaluateCDN(
		host.Origin,
		result.TLS.certDomain(),
		result.TLS.CertDomains,
		result.Network.CNAMEChain,
		result.HTTP.Headers,
		body,
		result.Network.ASN,
		result.Network.ASNOrg,
	)
	return evaluateResult(result)
}

var geo *Geo

