package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func dnsHTTPReply(query []byte, rcode byte) *http.Response {
	answer := append([]byte(nil), query...)
	answer[2], answer[3] = 0x81, 0x80|rcode
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/dns-message"}}, Body: io.NopCloser(bytes.NewReader(answer))}
}

func TestBlockedPrimaryUsesReserveAndRemembersIt(t *testing.T) {
	query := testQuery()
	primaryCancelled := make(chan struct{}, 1)
	var primaryCalls, reserveCalls atomic.Int32
	f := &dohFailover{delay: 5 * time.Millisecond, targets: []dohTarget{
		{"https://dns.privetdns.ru/dns-query/device/private", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			primaryCalls.Add(1)
			<-r.Context().Done()
			primaryCancelled <- struct{}{}
			return nil, r.Context().Err()
		})}},
		{"https://reserve.dot.privetdns.ru:8443/dns-query/device/private", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			reserveCalls.Add(1)
			if r.URL.Host != "reserve.dot.privetdns.ru:8443" || r.URL.Path != "/dns-query/device/private" {
				t.Error("credential path or endpoint changed")
			}
			return dnsHTTPReply(query, 0), nil
		})}},
	}}
	b := &bridge{failover: f}
	started := time.Now()
	if _, err := b.doh(query); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("waited for blocked primary timeout")
	}
	select {
	case <-primaryCancelled:
	case <-time.After(time.Second):
		t.Fatal("losing request not cancelled")
	}
	if _, err := b.doh(query); err != nil {
		t.Fatal(err)
	}
	if primaryCalls.Load() != 1 || reserveCalls.Load() != 2 {
		t.Fatal("working reserve was not preferred")
	}
}

func TestEndpointTargetsUseOnlyApprovedOriginsAndSameCredential(t *testing.T) {
	raw := "https://dns.privetdns.ru/dns-query/device/" + strings.Repeat("a", 43)
	original, _ := url.Parse(raw)
	f := newDoHFailover(original, []string{"31.76.244.138", "31.76.30.138"})
	if len(f.targets) != 5 {
		t.Fatalf("targets: %d", len(f.targets))
	}
	for _, target := range f.targets {
		u, err := validURL(target.endpoint)
		if err != nil || u.Path != original.Path {
			t.Fatal("unapproved endpoint or changed credential")
		}
		transport := target.client.Transport.(*http.Transport)
		if transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.ServerName != u.Hostname() {
			t.Fatal("TLS identity verification changed")
		}
	}
	for _, raw := range []string{
		"https://privetdns.ru/dns-query/device/" + strings.Repeat("a", 43),
		"https://reserve.dot.privetdns.ru:8443/dns-query/device/" + strings.Repeat("a", 43),
	} {
		if _, err := validURL(raw); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{
		"https://evil.example/dns-query/device/" + strings.Repeat("a", 43),
		"https://reserve.dot.privetdns.ru/dns-query/device/" + strings.Repeat("a", 43),
		"https://reserve.dot.privetdns.ru:443/dns-query/device/" + strings.Repeat("a", 43),
	} {
		if _, err := validURL(raw); err == nil {
			t.Fatal("accepted foreign origin or wrong port")
		}
	}
}

func TestDisabledCredentialDoesNotTryOtherReplicas(t *testing.T) {
	var otherCalls atomic.Int32
	f := &dohFailover{delay: time.Hour, targets: []dohTarget{
		{"https://dns.privetdns.ru/dns-query/device/private", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}},
		{"https://privetdns.ru/dns-query/device/private", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			otherCalls.Add(1)
			return dnsHTTPReply(testQuery(), 0), nil
		})}},
	}}
	_, err := (&bridge{failover: f}).doh(testQuery())
	if !errors.Is(err, errDoHUnauthorized) || otherCalls.Load() != 0 {
		t.Fatal("disabled key retried through another replica")
	}
}

func TestFailureDoesNotExposePersonalURL(t *testing.T) {
	f := &dohFailover{targets: []dohTarget{{"https://dns.privetdns.ru/dns-query/device/SECRET", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded })}}}}
	_, err := (&bridge{failover: f}).doh(testQuery())
	if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "dns-query") {
		t.Fatal("personal URL exposed in error")
	}
}

func TestServfailTriesAnotherIngress(t *testing.T) {
	f := &dohFailover{targets: []dohTarget{
		{"https://dns.privetdns.ru/dns-query/device/private", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return dnsHTTPReply(testQuery(), 2), nil })}},
		{"https://privetdns.ru/dns-query/device/private", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return dnsHTTPReply(testQuery(), 0), nil })}},
	}}
	answer, err := (&bridge{failover: f}).doh(testQuery())
	if err != nil || answer[3]&15 != 0 {
		t.Fatal("SERVFAIL prevented healthy reserve response")
	}
}
