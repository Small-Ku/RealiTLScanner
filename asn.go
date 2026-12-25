package main

import (
	"github.com/oschwald/maxminddb-golang"
	"log/slog"
	"net"
	"sync"
)

type ASNRecord struct {
	AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

type ASNDB struct {
	reader *maxminddb.Reader
	mu     sync.Mutex
}

func NewASNDB(path string) *ASNDB {
	if path == "" {
		return nil
	}
	reader, err := maxminddb.Open(path)
	if err != nil {
		slog.Warn("Cannot open ASN mmdb", "path", path, "err", err)
		return nil
	}
	slog.Info("Enabled ASN database", "path", path)
	return &ASNDB{reader: reader}
}

func (db *ASNDB) Lookup(ip net.IP) (string, string) {
	if db == nil || db.reader == nil {
		return "", ""
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	var record ASNRecord
	if err := db.reader.Lookup(ip, &record); err != nil {
		slog.Debug("Error reading ASN", "err", err)
		return "", ""
	}
	if record.AutonomousSystemNumber == 0 {
		return "", record.AutonomousSystemOrganization
	}
	asn := "AS" + itoa(record.AutonomousSystemNumber)
	return asn, record.AutonomousSystemOrganization
}

func itoa(value uint) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	pos := len(digits)
	for value > 0 {
		pos--
		digits[pos] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[pos:])
}
