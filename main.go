package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

var addr string
var in string
var port int
var thread int
var out string
var timeout int
var verbose bool
var enableIPv6 bool
var url string
var repeat int
var jsonOut string
var popularFile string
var cdnASNDBFile string

func main() {
	_ = os.Unsetenv("ALL_PROXY")
	_ = os.Unsetenv("HTTP_PROXY")
	_ = os.Unsetenv("HTTPS_PROXY")
	_ = os.Unsetenv("NO_PROXY")
	flag.StringVar(&addr, "addr", "", "Specify an IP, IP CIDR or domain to scan")
	flag.StringVar(&in, "in", "", "Specify a file that contains multiple "+
		"IPs, IP CIDRs or domains to scan, divided by line break")
	flag.IntVar(&port, "port", 443, "Specify a HTTPS port to check")
	flag.IntVar(&thread, "thread", 2, "Count of concurrent tasks")
	flag.StringVar(&out, "out", "out.csv", "Output file to store the result")
	flag.IntVar(&timeout, "timeout", 10, "Timeout for every check")
	flag.BoolVar(&verbose, "v", false, "Verbose output")
	flag.BoolVar(&enableIPv6, "46", false, "Enable IPv6 in additional to IPv4")
	flag.StringVar(&url, "url", "", "Crawl the domain list from a URL, "+
		"e.g. https://launchpad.net/ubuntu/+archivemirrors")
	flag.IntVar(&repeat, "repeat", 1, "TLS handshake repetitions for median latency (recommended: 3)")
	flag.StringVar(&jsonOut, "json", "", "Output structured results as JSON to this file (use - for stdout)")
	flag.StringVar(&popularFile, "popular-domains", "", "Override the built-in popular domain list with a file")
	flag.StringVar(&cdnASNDBFile, "asn-mmdb", "", "Optional MaxMind ASN mmdb file for ASN lookup")
	flag.Parse()
	if verbose {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelDebug,
		})))
	} else {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		})))
	}
	if !ExistOnlyOne([]string{addr, in, url}) {
		slog.Error("You must specify and only specify one of `addr`, `in`, or `url`")
		flag.PrintDefaults()
		return
	}
	outWriter := io.Discard
	var csvFile *os.File
	if out != "" {
		f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			slog.Error("Error opening file", "path", out)
			return
		}
		defer f.Close()
		_, _ = f.WriteString(CSVHeader)
		outWriter = f
		csvFile = f
	}
	var jsonFile *os.File
	jsonWriter := io.Discard
	if jsonOut != "" {
		if jsonOut == "-" {
			jsonWriter = os.Stdout
		} else {
			f, err := os.OpenFile(jsonOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
			if err != nil {
				slog.Error("Error opening JSON file", "path", jsonOut)
				return
			}
			defer f.Close()
			jsonFile = f
			jsonWriter = f
		}
	}
	var hostChan <-chan Host
	if addr != "" {
		hostChan = IterateAddr(addr)
	} else if in != "" {
		f, err := os.Open(in)
		if err != nil {
			slog.Error("Error reading file", "path", in)
			return
		}
		defer f.Close()
		hostChan = Iterate(f)
	} else {
		slog.Info("Fetching url...")
		resp, err := http.Get(url)
		if err != nil {
			slog.Error("Error fetching url", "err", err)
			return
		}
		defer resp.Body.Close()
		v, err := io.ReadAll(resp.Body)
		if err != nil {
			slog.Error("Error reading body", "err", err)
			return
		}
		arr := regexp.MustCompile("(http|https)://(.*?)[/\"<>\\s]+").FindAllStringSubmatch(string(v), -1)
		var domains []string
		for _, m := range arr {
			domains = append(domains, m[2])
		}
		domains = RemoveDuplicateStr(domains)
		slog.Info("Parsed domains", "count", len(domains))
		hostChan = Iterate(strings.NewReader(strings.Join(domains, "\n")))
	}
	outCh := OutWriter(outWriter)
	defer close(outCh)
	geo = NewGeo()
	asnDB := NewASNDB(cdnASNDBFile)
	popular := popularDomains
	if popularFile != "" {
		list, err := loadPopularDomains(popularFile)
		if err != nil {
			slog.Error("Error reading popular domains file", "path", popularFile, "err", err)
			return
		}
		popular = list
	}
	cfg := ScanConfig{
		Port:           port,
		Timeout:        timeout,
		Repeat:         repeat,
		ASNDB:          asnDB,
		PopularDomains: popular,
		Resolver:       newCachedResolver(),
	}
	var resultsMu sync.Mutex
	var results []Result
	var wg sync.WaitGroup
	wg.Add(thread)
	for i := 0; i < thread; i++ {
		go func() {
			for ip := range hostChan {
				result := ScanTarget(ip, cfg)
				outCh <- result.CSVRow()
				if jsonOut != "" {
					resultsMu.Lock()
					results = append(results, result)
					resultsMu.Unlock()
				}
				fmt.Printf("%s feasible=%v score=%d cdn=%s reason=%s\n",
					result.Origin, result.Feasible, result.Score, result.CDN.Level,
					firstReason(result.Reasons))
			}
			wg.Done()
		}()
	}
	t := time.Now()
	slog.Info("Started all scanning threads", "time", t)
	wg.Wait()
	if csvFile != nil {
		csvFile.Sync()
	}
	if jsonFile != nil {
		if err := writeJSON(jsonWriter, results); err != nil {
			slog.Error("Error writing JSON", "err", err)
		} else {
			jsonFile.Sync()
		}
	}
	slog.Info("Scanning completed", "time", time.Now(), "elapsed", time.Since(t).String())
}

func firstReason(reasons []string) string {
	if len(reasons) == 0 {
		return "ok"
	}
	return reasons[0]
}

