# Reality - TLS - Scanner

This fork keeps the upstream TLS scanning workflow and CLI while adding REALITY target suitability checks (CDN multi-signal detection, HTTP/certificate/ASN/latency signals, structured JSON output and scoring). Upstream attribution and MPL-2.0 LICENSE are preserved.

## Building

Requirement: Go 1.21+

```bash
go build
```

## Usage

It is recommended to run this tool locally, as running the scanner in the cloud may cause the VPS to be flagged.
```bash
# Show help
./RealiTLScanner

# Scan a specific IP, IP CIDR or domain:
./RealiTLScanner -addr 1.2.3.4
# Note: infinity mode will be enabled automatically if `addr` is an IP or domain

# Scan a list of targets from a file (targets should be divided by line break):
./RealiTLScanner -in in.txt

# Crawl domains from a URL and scan:
./RealiTLScanner -url https://launchpad.net/ubuntu/+archivemirrors

# Specify a port to scan, default: 443
./RealiTLScanner -addr 1.1.1.1 -port 443

# Show verbose output, including failed scans and infeasible targets:
./RealiTLScanner -addr 1.2.3.0/24 -v

# Save results to a file, default: out.csv
./RealiTLScanner -addr www.microsoft.com -out file.csv

# Set a thread count, default: 1
./RealiTLScanner -addr wiki.ubuntu.com -thread 10

# Set a timeout for each scan, default: 10 (seconds)
./RealiTLScanner -addr 107.172.1.1/16 -timeout 5

# Repeat TLS handshakes and use the median latency (recommended: 3)
./RealiTLScanner -in domains.txt -thread 8 -repeat 3

# Structured JSON output (one array with one object per target; "-" for stdout)
./RealiTLScanner -in domains.txt -json result.json -out result.csv

# Override the built-in popular domain list (one domain per line, "#" comments)
./RealiTLScanner -in domains.txt -popular-domains popular.txt

# Optional MaxMind ASN database for ASN/organization (alternative: Team Cymru DNS)
./RealiTLScanner -in domains.txt -asn-mmdb GeoLite2-ASN.mmdb
```
### In docker way
Build container by yourself (you do not needed in golonag on your host)
```bash
docker build -t realitlscanner .
```
Run and research
```bash
# show help
docker run --rm realitlscanner
# scan
docker run --rm realitlscanner -addr 1.1.1.1
```
### Enable Geo IP

To enable Geo IP information, place a MaxMind GeoLite2/GeoIP2 Country Database in the executing folder with the exact name `Country.mmdb`. You can download one from [here](https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb).

### ASN data source trade-off

ASN/organization is resolved in this order:
1. `-asn-mmdb <file>`: optional MaxMind GeoLite2-ASN / GeoIP2-ASN mmdb (offline, fast, no DNS dependency; you supply the database).
2. Team Cymru DNS (`<reversed-ip>.origin.asn.cymru.com` / `.origin6.asn.cymru.com` TXT): zero extra files or dependencies, works out of the box, but needs outbound DNS and is cached per run for 5 minutes.

If neither yields data, `ASN`/`ASN_ORG` stay empty without failing the scan. Cymru's org field is the registration date rather than a provider name, so org-based CDN hints are opportunistic; known CDN ASNs (16509, 14618, 13335, 54113, 20940, 16625, 19551) are matched by number.

## New checks

- **TLS**: TLS version, ALPN, curve (including `X25519MLKEM768`), certificate CN/SAN match against SNI, issuer, chain byte length and count, signature/public-key algorithm, expiry date and remaining days.
- **CDN multi-signal detection** (`cdn=none|suspected|confirmed`, with `evidence[]`):
  - CNAME chain keywords: `cloudfront`, `fastly`, `akamai`, `cloudflare`, `impervadns`, `aaplimg`, `azureedge`, `cdn77`, `keycdn`, `stackpath`, `limelight`, `edgecast`, `gcdn`, `b-cdn`, `bunnycdn`, `sucuri`, `incapsula`, `imperva`, `adobeaemcloud`, `mlycdn`, `cdn`, `trafficmanager`, etc. `trafficmanager` and generic `cdn` are weak signals (`suspected`) unless corroborated by another signal.
  - HTTP headers: `server`, `cf-ray`, `x-served-by`, `x-cache`, `x-cache-hits`, `x-amz-cf-pop`, `x-amz-cf-id`, `x-cdn`, `x-iinfo`, `x-mly-id`, `x-mly-cache`, `x-akamai-*`, `via` containing `cloudfront`/`varnish`/`akamai`/`fastly`/`imperva`/`mly`.
  - HTTP body fingerprints for bot/CDN challenge pages (e.g. `_Incapsula_Resource`, Cloudflare verification), read up to 8 KiB.
  - Certificate CN differing from the target registrable domain (e.g. `imperva.com` on `www.cityu.edu.hk`, even when the SAN list also contains the target domain).
  - IP ASN belonging to a known CDN provider.
  - `confirmed` is not a hard failure, but deducts heavily and adds a fallback abuse risk reason.
- **HTTP behavior**: status code, redirect flag and target, `server` header. 403/404 are informational only (common on download CDNs).
- **Network**: resolved IPv4/IPv6 addresses, CNAME chain, ASN and organization, country via the existing `Country.mmdb` mechanism.
- **Latency**: median TLS handshake time in milliseconds over `-repeat N` attempts (default 1, recommended 3).
- **Popular domains**: small built-in list of common REALITY tutorial domains (`microsoft`/`apple`/`google`/`cloudflare`/`amazon`/`speedtest` subdomains, etc.). A hit adds a warning only; use `-popular-domains` to replace the list.

## Score rules (0-100)

Start at 100 and apply every matching rule (clamped to `[0, 100]`):

| Condition | Delta | Feasible |
| --- | ---: | --- |
| TLS version is not 1.3 | -40 | false |
| ALPN does not contain `h2` | -30 | false |
| Certificate CN/SAN does not match SNI | -25 | false |
| Certificate expired | -25 | false |
| Certificate expires within 30 days | -10 | true |
| `cdn=confirmed` | -35 | true |
| `cdn=suspected` | -15 | true |
| Same-site redirect | -5 | true |
| Cross-site redirect | -20 | true |
| HTTP 403/404, popular domain | 0 (warning/reason only) | true |

`feasible=false` is triggered only by TLS 1.3 / ALPN `h2` / certificate SAN match / certificate expiry failures, plus DNS/dial/handshake errors (score 0). CDN detection never marks a target infeasible by itself. Scoring is covered by `checks_test.go`.

## Output

- **CSV (`-out`)**: preserves all 11 upstream columns (`IP,ORIGIN,TLS,ALPN,CURVE,CERT_LENGTH,CERT_SIGNATURE,CERT_PUBLICKEY,CERT_DOMAIN,CERT_ISSUER,GEO_CODE`) in order and appends 18 columns: `FEASIBLE,SCORE,REASONS,WARNINGS,CDN,CDN_EVIDENCE,HTTP_STATUS,HTTP_REDIRECT,HTTP_REDIRECT_TARGET,HTTP_SERVER,CERT_EXPIRY,CERT_DAYS_REMAINING,HANDSHAKE_MS,CNAME_CHAIN,ASN,ASN_ORG,RESOLVED_IPS,POPULAR_DOMAIN`.
- **JSON (`-json`)**: array of objects, one per target, each with `feasible`, `score`, `reasons[]`, `warnings[]` and structured `tls`, `cdn`, `http`, `network`, `handshake_latency_ms`, `popular_domain` fields.
- **Terminal**: one concise line per target (`origin feasible=... score=... cdn=... reason=...`). `-v` keeps upstream debug logging.

## Differences from upstream

- TLS handshake core, `-addr` (including unlimited CIDR scanning with no extra limit flags), `-in`, `-url`, `-port`, `-thread`, `-timeout`, `-out`, `-v`, `-46` behavior are unchanged; added flags are `-repeat`, `-json`, `-popular-domains`, `-asn-mmdb`.
- Upstream wrote only feasible TLS 1.3+h2 rows to CSV and dropped failures; this fork writes every scanned target with `FEASIBLE`/`SCORE`/`REASONS` so rejected candidates are auditable.
- New external dependency: none. ASN mmdb reading uses `github.com/oschwald/maxminddb-golang`, already a transitive dependency of `geoip2-golang`; no unknown binaries are bundled.

## Demo

Example stdout:

```bash
2024/02/08 20:51:10 INFO Started all scanning threads time=2024-02-08T20:51:10.017+08:00
2024/02/08 20:51:10 INFO Connected to target feasible=true host=107.172.103.9 tls=1.3 alpn=h2 domain=rocky-linux.tk issuer="Let's Encrypt"
2024/02/08 20:51:10 INFO Connected to target feasible=true host=107.172.103.11 tls=1.3 alpn=h2 domain=rn.allinai.dev issuer="Let's Encrypt"
2024/02/08 20:51:13 INFO Connected to target feasible=true host=107.172.103.16 tls=1.3 alpn=h2 domain=san.hiddify01.foshou.vip issuer="Let's Encrypt"
2024/02/08 20:51:13 INFO Connected to target feasible=true host=107.172.103.19 tls=1.3 alpn=h2 domain=mgzx19.cnscholar.top issuer="Let's Encrypt"
2024/02/08 20:51:13 INFO Connected to target feasible=true host=107.172.103.22 tls=1.3 alpn=h2 domain=hy2.znull.top issuer=ZeroSSL
2024/02/08 20:51:21 INFO Connected to target feasible=true host=107.172.103.37 tls=1.3 alpn=h2 domain=c1.webgenbd.com issuer="Let's Encrypt"
2024/02/08 20:51:23 INFO Connected to target feasible=true host=107.172.103.46 tls=1.3 alpn=h2 domain=racknerd.myideal.xyz issuer="Let's Encrypt"
2024/02/08 20:51:38 INFO Scanning completed time=2024-02-08T20:51:38.988+08:00 elapsed=28.97043s
```

Example output file:

```csv
IP,ORIGIN,CERT_DOMAIN,CERT_ISSUER,GEO_CODE
202.70.64.2,ntc.net.np,*.ntc.net.np,"GlobalSign nv-sa",NP
196.200.160.70,mirror.marwan.ma,mirror.marwan.ma,"Let's Encrypt",MA
103.194.167.213,mirror.i3d.net,*.i3d.net,"Sectigo Limited",JP
194.127.172.131,nl.mirrors.clouvider.net,nl.mirrors.clouvider.net,"Let's Encrypt",NL
202.36.220.86,mirror.2degrees.nz,mirror.2degrees.nz,"Let's Encrypt",NZ
202.36.220.86,ubuntu.mirrors.theom.nz,mirror.2degrees.nz,"Let's Encrypt",NZ
158.37.28.65,ubuntu.hi.no,alma.hi.no,"Let's Encrypt",NO
193.136.164.6,ftp.rnl.tecnico.ulisboa.pt,ftp.rnl.ist.utl.pt,"Let's Encrypt",PT
75.2.60.5,cesium.di.uminho.pt,cesium.di.uminho.pt,"Let's Encrypt",US
195.14.50.21,mirror.corbina.net,ftp.corbina.net,"Let's Encrypt",RU
```

