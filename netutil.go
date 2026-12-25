package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

type resolverCacheKey struct {
	kind string
	name string
}

type cachedResolver struct {
	inner   *net.Resolver
	mu      sync.Mutex
	entries map[resolverCacheKey][]string
	ttl     time.Duration
}

func newCachedResolver() *cachedResolver {
	return &cachedResolver{
		inner:   &net.Resolver{},
		entries: make(map[resolverCacheKey][]string),
		ttl:     5 * time.Minute,
	}
}

func (r *cachedResolver) get(kind, name string, query func(context.Context) ([]string, error)) []string {
	key := resolverCacheKey{kind: kind, name: name}
	r.mu.Lock()
	if values, ok := r.entries[key]; ok {
		r.mu.Unlock()
		return values
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	values, err := query(ctx)
	if err != nil {
		return nil
	}
	r.mu.Lock()
	r.entries[key] = values
	r.mu.Unlock()
	return values
}

func (r *cachedResolver) LookupCNAME(name string) string {
	values := r.get("cname", strings.ToLower(name), func(ctx context.Context) ([]string, error) {
		result, err := r.inner.LookupCNAME(ctx, name)
		if err != nil {
			return nil, err
		}
		return []string{result}, nil
	})
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func (r *cachedResolver) LookupIPAddr(name string) []net.IPAddr {
	values := r.get("ip", strings.ToLower(name), func(ctx context.Context) ([]string, error) {
		addrs, err := r.inner.LookupIPAddr(ctx, name)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			out = append(out, addr.IP.String())
		}
		return out, nil
	})
	addrs := make([]net.IPAddr, 0, len(values))
	for _, value := range values {
		if ip := net.ParseIP(value); ip != nil {
			addrs = append(addrs, net.IPAddr{IP: ip})
		}
	}
	return addrs
}

func (r *cachedResolver) LookupTXT(name string) []string {
	return r.get("txt", strings.ToLower(name), func(ctx context.Context) ([]string, error) {
		return r.inner.LookupTXT(ctx, name)
	})
}
