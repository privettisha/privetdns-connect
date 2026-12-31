package main

import (
	"testing"
)

func TestValidatePersonalURL(t *testing.T) {
	good := "https://dns.privetdns.ru/dns-query/device/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno"
	if got, err := validatePersonalURL(good); err != nil || got != good {
		t.Fatalf("valid URL rejected: %q %v", got, err)
	}
	for _, value := range []string{
		"https://privetdns.ru/dns-query/device/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno",
		"https://reserve.dot.privetdns.ru:8443/dns-query/device/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno",
	} {
		if got, err := validatePersonalURL(value); err != nil || got != value {
			t.Fatalf("valid reserve rejected: %q %v", got, err)
		}
	}
	bad := []string{
		"https://reserve.dot.privetdns.ru:443/dns-query/device/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno",
		"https://reserve.dot.privetdns.ru/dns-query/device/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno",
		"http://dns.privetdns.ru/dns-query/device/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno",
		"https://evil.example/dns-query/device/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno",
		good + "?x=1", good + " ", "https://dns.privetdns.ru/dns-query/device/short",
	}
	for _, value := range bad {
		if _, err := validatePersonalURL(value); err == nil {
			t.Fatalf("invalid URL accepted: %q", value)
		}
	}
}

func TestNormalizeServers(t *testing.T) {
	got := normalizeServers([]string{"192.168.1.1", "192.168.1.1", "::1", "fe80::1", "8.8.8.8"}, 4)
	if len(got) != 2 || got[0] != "192.168.1.1" || got[1] != "8.8.8.8" {
		t.Fatalf("unexpected servers: %#v", got)
	}
	observed := normalizeAdapterServers([]string{"127.0.0.1", "::1"}, 4)
	if len(observed) != 1 || observed[0] != "127.0.0.1" {
		t.Fatalf("live loopback DNS was discarded: %#v", observed)
	}
}

func TestSnapshotInstalledLoopbackDNS(t *testing.T) {
	for _, tc := range []struct {
		address string
		family  int
	}{{"127.0.0.1", 4}, {"::1", 6}} {
		state, err := snapshotDNSFamily(tc.address, []string{tc.address}, tc.family, true)
		if err != nil || !isOurLoopback(state, tc.address) {
			t.Fatalf("installed IPv%d DNS cannot be removed: %#v %v", tc.family, state, err)
		}
		if len(normalizeServers(state.Servers, tc.family)) != 0 {
			t.Fatal("loopback must not become an upstream resolver")
		}
	}
}

func TestSnapshotPreservesCustomDNSAndRejectsInvalidSettings(t *testing.T) {
	state, err := snapshotDNSFamily("127.0.0.1, 192.168.1.1", nil, 4, true)
	if err != nil || len(state.Servers) != 2 || isOurLoopback(state, "127.0.0.1") {
		t.Fatalf("mixed third-party DNS must not be treated as ours: %#v %v", state, err)
	}
	if _, err := snapshotDNSFamily("broken", nil, 4, true); err == nil {
		t.Fatal("invalid static settings silently accepted")
	}
	state, err = snapshotDNSFamily("", []string{"192.168.1.1"}, 4, true)
	if err != nil || state.Mode != "automatic" || state.Servers[0] != "192.168.1.1" {
		t.Fatal("automatic settings changed")
	}
}

func TestOrdinaryResolversKeepNetworkFirstAndAddFallback(t *testing.T) {
	got := ordinaryResolvers([]string{"192.168.1.1", "1.1.1.1"}, []string{"fe80::1"})
	want := []string{"192.168.1.1", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	if len(got) != len(want) {
		t.Fatalf("unexpected resolver count: %#v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("unexpected resolver order: %#v", got)
		}
	}
}

func TestFamilyComparison(t *testing.T) {
	autoA := dnsFamilyState{Mode: "automatic", Servers: []string{"192.168.1.1"}}
	autoB := dnsFamilyState{Mode: "automatic", Servers: []string{"10.0.0.1"}}
	if !sameFamily(autoA, autoB) {
		t.Fatal("automatic DNS should compare by mode")
	}
	static := dnsFamilyState{Mode: "static", Servers: []string{"127.0.0.1"}}
	if !isOurLoopback(static, "127.0.0.1") || sameFamily(static, autoA) {
		t.Fatal("static DNS comparison failed")
	}
	if !isOnlyDNS([]string{"127.0.0.1"}, "127.0.0.1") || isOnlyDNS([]string{"127.0.0.1", "8.8.8.8"}, "127.0.0.1") {
		t.Fatal("live DNS comparison failed")
	}
}

func TestDNSInstallVerificationAcceptsWorkingWindowsResolverWithStaleAdapterList(t *testing.T) {
	if loopbackDNSApplied([]string{"192.168.1.1"}, []string{"2001:db8::1"}, true) {
		t.Fatal("stale adapter list must not look applied")
	}
	if !dnsInstallVerified(false, true) {
		t.Fatal("a verified Windows system lookup must prevent a false rollback")
	}
	if dnsInstallVerified(false, false) {
		t.Fatal("installation must fail when neither verification path succeeds")
	}
}

func TestDecodeCommandOutput(t *testing.T) {
	input := []byte{0xff, 0xfe, '<', 0, 'T', 0, 'a', 0, 's', 0, 'k', 0, '>', 0}
	if got := decodeCommandOutput(input); got != "<Task>" {
		t.Fatalf("unexpected UTF-16 output: %q", got)
	}
	if got := decodeCommandOutput([]byte("plain")); got != "plain" {
		t.Fatalf("unexpected plain output: %q", got)
	}
	if got := decodeCommandOutput([]byte{0x8e, 0xe8, 0xa8, 0xa1, 0xaa, 0xa0}); got != "" {
		t.Fatalf("invalid OEM output must not be shown as mojibake: %q", got)
	}
}

func TestParseNRPTDomainsAndStableRuleNames(t *testing.T) {
	domains, err := parseNRPTDomains([]byte("# comment\nGemini.Google.Com\r\nchatgpt.com\n"))
	if err != nil || len(domains) != 2 || domains[0] != "gemini.google.com" {
		t.Fatalf("unexpected domains: %#v %v", domains, err)
	}
	name := nrptRuleName(domains[0])
	if !validNRPTRuleName(name) || name != nrptRuleName("gemini.google.com") {
		t.Fatalf("invalid stable rule name: %q", name)
	}
	for _, input := range []string{"", "example", "bad_name.example", "a..example.com", "example.com\nexample.com"} {
		if _, err := parseNRPTDomains([]byte(input)); err == nil {
			t.Fatalf("invalid domain payload accepted: %q", input)
		}
	}
	if validNRPTRuleName(`PrivetDNS-../../DnsPolicyConfig`) {
		t.Fatal("unsafe registry rule name accepted")
	}
}

func TestMissingAdapterDNSRecovery(t *testing.T) {
	tests := []struct {
		name, raw    string
		saved        dnsFamilyState
		family       int
		want         string
		change, fail bool
	}{
		{"removed DHCP adapter", "127.0.0.1", dnsFamilyState{Mode: "automatic"}, 4, "", true, false},
		{"removed static adapter", "127.0.0.1", dnsFamilyState{Mode: "static", Servers: []string{"192.168.1.1", "1.1.1.1"}}, 4, "192.168.1.1,1.1.1.1", true, false},
		{"IPv6", "::1", dnsFamilyState{Mode: "static", Servers: []string{"2606:4700:4700::1111"}}, 6, "2606:4700:4700::1111", true, false},
		{"already restored", "1.1.1.1", dnsFamilyState{Mode: "automatic"}, 4, "1.1.1.1", false, false},
		{"no retained setting", "", dnsFamilyState{Mode: "automatic"}, 4, "", false, false},
		{"mixed custom loopback", "127.0.0.1,8.8.8.8", dnsFamilyState{Mode: "automatic"}, 4, "", false, true},
		{"different local resolver", "127.0.0.2", dnsFamilyState{Mode: "automatic"}, 4, "", false, true},
		{"invalid saved static", "127.0.0.1", dnsFamilyState{Mode: "static"}, 4, "", false, true},
		{"never restore own loopback", "127.0.0.1", dnsFamilyState{Mode: "static", Servers: []string{"127.0.0.1"}}, 4, "", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, change, err := missingAdapterDNSValue(tt.raw, tt.saved, tt.family)
			if (err != nil) != tt.fail || got != tt.want || change != tt.change {
				t.Fatalf("got %q, %v, %v", got, change, err)
			}
		})
	}
}
