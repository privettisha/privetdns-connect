package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"
)

var errDoHUnauthorized = errors.New("personal DNS access is disabled or expired")

func approvedDoHHost(host, port string) bool {
	return ((host == "dns.privetdns.ru" || host == "privetdns.ru") && port == "") ||
		(host == "reserve.dot.privetdns.ru" && port == "8443")
}

type dohTarget struct {
	endpoint string
	client   *http.Client
}

type dohFailover struct {
	targets   []dohTarget
	delay     time.Duration
	mu        sync.Mutex
	preferred int
}

func newDoHFailover(original *url.URL, bootstrap []string) *dohFailover {
	state := &dohFailover{delay: 200 * time.Millisecond}
	seen := make(map[string]bool)
	add := func(host, port, ip string) {
		authority := host
		if port != "443" {
			authority += ":" + port
		}
		endpoint := "https://" + authority + original.EscapedPath()
		key := ip + ":" + port + endpoint
		if !seen[key] {
			seen[key] = true
			state.targets = append(state.targets, dohTarget{endpoint, dohClientAt(ip, host, port)})
		}
	}
	switch original.Hostname() {
	case "dns.privetdns.ru":
		for _, ip := range bootstrap {
			add("dns.privetdns.ru", "443", ip)
		}
	case "privetdns.ru":
		add("privetdns.ru", "443", "144.31.238.167")
	case "reserve.dot.privetdns.ru":
		add("reserve.dot.privetdns.ru", "8443", "31.76.30.138")
		add("reserve.dot.privetdns.ru", "8443", "31.76.244.138")
	}
	// These are alternative authenticated DNS entrances. Each replica preserves
	// the selected egress; the bridge never sends service names to public DNS.
	add("privetdns.ru", "443", "144.31.238.167")
	add("reserve.dot.privetdns.ru", "8443", "31.76.30.138")
	add("reserve.dot.privetdns.ru", "8443", "31.76.244.138")
	add("dns.privetdns.ru", "443", "31.76.244.138")
	add("dns.privetdns.ru", "443", "31.76.30.138")
	return state
}

func (f *dohFailover) query(b *bridge, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f.mu.Lock()
	preferred := f.preferred
	f.mu.Unlock()
	type result struct {
		index  int
		answer []byte
		err    error
	}
	results := make(chan result, len(f.targets))
	for position := range f.targets {
		index := (preferred + position) % len(f.targets)
		go func(index, position int) {
			if position > 0 {
				timer := time.NewTimer(time.Duration(position) * f.delay)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					return
				}
			}
			answer, err := b.dohAt(ctx, query, f.targets[index].client, f.targets[index].endpoint)
			results <- result{index, answer, err}
		}(index, position)
	}
	var temporary []byte
	for pending := len(f.targets); pending > 0; pending-- {
		select {
		case <-ctx.Done():
			if temporary != nil {
				return temporary, nil
			}
			return nil, errors.New("PrivetDNS HTTPS endpoints did not answer before the deadline")
		case reply := <-results:
			if errors.Is(reply.err, errDoHUnauthorized) {
				return nil, errDoHUnauthorized
			}
			if reply.err != nil {
				continue
			}
			if reply.answer[3]&15 == 2 {
				temporary = reply.answer
				continue
			}
			f.mu.Lock()
			f.preferred = reply.index
			f.mu.Unlock()
			return reply.answer, nil
		}
	}
	if temporary != nil {
		return temporary, nil
	}
	return nil, errors.New("PrivetDNS HTTPS endpoints are unreachable")
}
