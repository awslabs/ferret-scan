// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ipaddress

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

func TestIPAddressValidator_PublicIPs(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name        string
		content     string
		expectMatch bool
		description string
	}{
		{
			name:        "Public IP 203.0.113.50 is in TEST-NET-3 range",
			content:     "server address 203.0.113.50 for access",
			expectMatch: false,
			description: "RFC 5737 TEST-NET-3 range should be filtered as non-sensitive",
		},
		{
			name:        "Public IP 198.51.100.14 is in TEST-NET-2 range",
			content:     "host 198.51.100.14 running services",
			expectMatch: false,
			description: "RFC 5737 TEST-NET-2 range should be filtered as non-sensitive",
		},
		{
			name:        "Public IP 172.217.14.206 (Google)",
			content:     "connection to server 172.217.14.206 established",
			expectMatch: true,
			description: "Public routable IP should be detected as sensitive",
		},
		{
			name:        "Public IP 54.239.28.85 (AWS range)",
			content:     "endpoint 54.239.28.85 is live",
			expectMatch: true,
			description: "Public AWS IP should be detected as sensitive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("ValidateContent returned error: %v", err)
			}
			if tt.expectMatch && len(matches) == 0 {
				t.Errorf("Expected match but got none: %s", tt.description)
			}
			if !tt.expectMatch && len(matches) > 0 {
				t.Errorf("Expected no match but got %d: %s", len(matches), tt.description)
			}
		})
	}
}

func TestIPAddressValidator_PrivateIPs(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "Private 10.0.0.1",
			content: "server at 10.0.0.1 running",
		},
		{
			name:    "Private 192.168.1.1",
			content: "router gateway 192.168.1.1",
		},
		{
			name:    "Private 172.16.0.0",
			content: "subnet 172.16.0.0 configured",
		},
		{
			name:    "Private 10.255.255.255",
			content: "address 10.255.255.255 in use",
		},
		{
			name:    "Private 192.168.0.100",
			content: "dhcp lease 192.168.0.100",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("ValidateContent returned error: %v", err)
			}
			if len(matches) > 0 {
				t.Errorf("Private IP should NOT be detected as sensitive, got %d matches", len(matches))
			}
		})
	}
}

func TestIPAddressValidator_ReservedIPs(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "Loopback 127.0.0.1",
			content: "localhost 127.0.0.1 running",
		},
		{
			name:    "All zeros 0.0.0.0",
			content: "bind to 0.0.0.0 for all interfaces",
		},
		{
			name:    "Broadcast 255.255.255.255",
			content: "broadcast address 255.255.255.255",
		},
		{
			name:    "Link-local 169.254.1.1",
			content: "APIPA address 169.254.1.1 assigned",
		},
		{
			name:    "Link-local 169.254.254.254",
			content: "link-local 169.254.254.254 detected",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("ValidateContent returned error: %v", err)
			}
			if len(matches) > 0 {
				t.Errorf("Reserved IP should NOT be detected as sensitive, got %d matches", len(matches))
			}
		})
	}
}

func TestIPAddressValidator_MulticastIPs(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "Multicast 224.0.0.1",
			content: "multicast group 224.0.0.1",
		},
		{
			name:    "Multicast 239.255.255.255",
			content: "multicast 239.255.255.255 joined",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("ValidateContent returned error: %v", err)
			}
			if len(matches) > 0 {
				t.Errorf("Multicast IP should NOT be detected as sensitive, got %d matches", len(matches))
			}
		})
	}
}

func TestIPAddressValidator_CommonDNS(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "Google DNS 8.8.8.8",
			content: "nameserver 8.8.8.8",
		},
		{
			name:    "Cloudflare DNS 1.1.1.1",
			content: "dns server 1.1.1.1",
		},
		{
			name:    "Google DNS secondary 8.8.4.4",
			content: "nameserver 8.8.4.4",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("ValidateContent returned error: %v", err)
			}
			// Common public DNS servers are filtered out as non-sensitive
			if len(matches) > 0 {
				t.Errorf("Common public DNS IP should NOT be detected as sensitive, got %d matches", len(matches))
			}
		})
	}
}

func TestIPAddressValidator_FalsePositives(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name        string
		content     string
		description string
	}{
		{
			name:        "Version number 4.12.0.1 has reduced confidence",
			content:     "version 4.12.0.1 released",
			description: "Version numbers with 'version' context should have reduced confidence",
		},
		{
			name:        "Build number 2.0.0.1 has reduced confidence",
			content:     "build 2.0.0.1 is ready",
			description: "Build numbers with 'build' context should have reduced confidence",
		},
		{
			name:        "IP in test context has reduced confidence",
			content:     "test data: 54.239.28.85 for demo",
			description: "IPs in test context should have reduced confidence",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("ValidateContent returned error: %v", err)
			}
			// These are technically routable IPs, so they may still match but with reduced confidence.
			// The negative context keywords (version, build, test) reduce confidence via AnalyzeContext.
			if len(matches) > 0 {
				for _, m := range matches {
					if m.Confidence >= 100 {
						t.Errorf("Expected reduced confidence for %q in negative context, got %f: %s",
							m.Text, m.Confidence, tt.description)
					}
				}
			}
		})
	}
}

func TestIPAddressValidator_ContextAnalysis(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name           string
		match          string
		contextLine    string
		expectPositive bool
		description    string
	}{
		{
			name:           "Server context boosts confidence",
			match:          "172.217.14.206",
			contextLine:    "the server IP is 172.217.14.206 for production",
			expectPositive: true,
			description:    "Server/host context should boost confidence",
		},
		{
			name:           "Network context boosts confidence",
			match:          "172.217.14.206",
			contextLine:    "network endpoint 172.217.14.206 configured",
			expectPositive: true,
			description:    "Network context should boost confidence",
		},
		{
			name:           "Version context reduces confidence",
			match:          "4.12.0.1",
			contextLine:    "release version 4.12.0.1 is available",
			expectPositive: false,
			description:    "Version/build context should reduce confidence",
		},
		{
			name:           "Build context reduces confidence",
			match:          "2.0.0.1",
			contextLine:    "build revision 2.0.0.1 deployed",
			expectPositive: false,
			description:    "Build/revision context should reduce confidence",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			contextInfo := detector.ContextInfo{
				FullLine: tt.contextLine,
			}
			impact := v.AnalyzeContext(tt.match, contextInfo)
			if tt.expectPositive && impact <= 0 {
				t.Errorf("Expected positive context impact, got %f: %s", impact, tt.description)
			}
			if !tt.expectPositive && impact >= 0 {
				t.Errorf("Expected negative context impact, got %f: %s", impact, tt.description)
			}
		})
	}
}

func TestIPAddressValidator_EdgeCases(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name        string
		content     string
		expectMatch bool
		description string
	}{
		{
			name:        "IP with port - private IP",
			content:     "connect to 192.168.1.1:8080 for the service",
			expectMatch: false,
			description: "Private IP with port should not be detected",
		},
		{
			name:        "CIDR notation - private range",
			content:     "subnet 10.0.0.0/8 is configured",
			expectMatch: false,
			description: "Private IP in CIDR notation should not be detected",
		},
		{
			name:        "Multiple IPs on one line - all private",
			content:     "route from 10.0.0.1 to 192.168.1.1 via gateway",
			expectMatch: false,
			description: "Multiple private IPs should not produce matches",
		},
		{
			name:        "Empty content",
			content:     "",
			expectMatch: false,
			description: "Empty content should produce no matches",
		},
		{
			name:        "No IPs in content",
			content:     "This is just a regular line of text with no IPs",
			expectMatch: false,
			description: "Content without IPs should produce no matches",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("ValidateContent returned error: %v", err)
			}
			if tt.expectMatch && len(matches) == 0 {
				t.Errorf("Expected match but got none: %s", tt.description)
			}
			if !tt.expectMatch && len(matches) > 0 {
				t.Errorf("Expected no match but got %d: %s", len(matches), tt.description)
			}
		})
	}
}

func TestIPAddressValidator_CalculateConfidence(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name              string
		ip                string
		expectHighConf    bool
		expectTestIPCheck bool
		description       string
	}{
		{
			name:              "Public routable IP gets high confidence",
			ip:                "172.217.14.206",
			expectHighConf:    true,
			expectTestIPCheck: true,
			description:       "Public IPs should get confidence boost",
		},
		{
			name:              "Private IP gets lower confidence",
			ip:                "192.168.1.1",
			expectHighConf:    false,
			expectTestIPCheck: true,
			description:       "Private IPs should get a confidence penalty",
		},
		{
			name:              "Known test IP gets penalty",
			ip:                "192.0.2.1",
			expectHighConf:    false,
			expectTestIPCheck: false,
			description:       "RFC 5737 test IPs should fail the not_test_ip check",
		},
		{
			name:              "Loopback gets penalty",
			ip:                "127.0.0.1",
			expectHighConf:    false,
			expectTestIPCheck: false,
			description:       "Loopback should fail test IP check and get reserved penalty",
		},
		{
			name:              "Common DNS gets boost",
			ip:                "8.8.8.8",
			expectHighConf:    false,
			expectTestIPCheck: false,
			description:       "8.8.8.8 is in knownTestPatterns so not_test_ip is false",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			confidence, checks := v.CalculateConfidence(tt.ip)

			if tt.expectHighConf && confidence < 80 {
				t.Errorf("Expected high confidence for %s, got %f: %s", tt.ip, confidence, tt.description)
			}
			if !tt.expectHighConf && confidence >= 100 {
				t.Errorf("Expected reduced confidence for %s, got %f: %s", tt.ip, confidence, tt.description)
			}
			if checks["not_test_ip"] != tt.expectTestIPCheck {
				t.Errorf("Expected not_test_ip=%v for %s, got %v: %s",
					tt.expectTestIPCheck, tt.ip, checks["not_test_ip"], tt.description)
			}
		})
	}
}

func TestIPAddressValidator_AnalyzeIPStructure(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name         string
		ip           string
		patternName  string
		expectedType string
		description  string
	}{
		{
			name:         "Private IP classification",
			ip:           "10.0.0.1",
			patternName:  "IPv4_Standard",
			expectedType: "Private",
			description:  "10.x.x.x should be classified as Private",
		},
		{
			name:         "Loopback classification",
			ip:           "127.0.0.1",
			patternName:  "IPv4_Standard",
			expectedType: "Loopback",
			description:  "127.x.x.x should be classified as Loopback",
		},
		{
			name:         "Public IP classification",
			ip:           "172.217.14.206",
			patternName:  "IPv4_Standard",
			expectedType: "Public",
			description:  "Routable IP should be classified as Public",
		},
		{
			name:         "Multicast classification",
			ip:           "224.0.0.1",
			patternName:  "IPv4_Standard",
			expectedType: "Multicast",
			description:  "224.x.x.x should be classified as Multicast",
		},
		{
			name:         "Link-local classification",
			ip:           "169.254.1.1",
			patternName:  "IPv4_Standard",
			expectedType: "Link-Local",
			description:  "169.254.x.x should be classified as Link-Local",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pattern := ipPattern{
				name:    tt.patternName,
				version: "IPv4",
			}
			result := v.AnalyzeIPStructure(tt.ip, pattern)
			if result["type"] != tt.expectedType {
				t.Errorf("Expected type %s for %s, got %s: %s",
					tt.expectedType, tt.ip, result["type"], tt.description)
			}
		})
	}
}

func TestIPAddressValidator_IsSensitiveIP(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name        string
		ip          string
		isSensitive bool
		description string
	}{
		{
			name:        "Public routable IP is sensitive",
			ip:          "172.217.14.206",
			isSensitive: true,
			description: "Public IPs should be considered sensitive",
		},
		{
			name:        "Private IP is not sensitive",
			ip:          "192.168.1.1",
			isSensitive: false,
			description: "Private IPs are not sensitive",
		},
		{
			name:        "Loopback is not sensitive",
			ip:          "127.0.0.1",
			isSensitive: false,
			description: "Loopback is not sensitive",
		},
		{
			name:        "Google DNS is not sensitive",
			ip:          "8.8.8.8",
			isSensitive: false,
			description: "Well-known DNS servers are not uniquely identifying",
		},
		{
			name:        "Test range is not sensitive",
			ip:          "192.0.2.50",
			isSensitive: false,
			description: "RFC 5737 documentation ranges are not sensitive",
		},
		{
			name:        "Invalid IP is not sensitive",
			ip:          "999.999.999.999",
			isSensitive: false,
			description: "Invalid IPs should not be considered sensitive",
		},
		{
			name:        "Broadcast is not sensitive",
			ip:          "255.255.255.255",
			isSensitive: false,
			description: "Broadcast address is not sensitive",
		},
		{
			name:        "All zeros is not sensitive",
			ip:          "0.0.0.0",
			isSensitive: false,
			description: "0.0.0.0 is not sensitive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := v.isSensitiveIP(tt.ip)
			if result != tt.isSensitive {
				t.Errorf("isSensitiveIP(%s) = %v, want %v: %s",
					tt.ip, result, tt.isSensitive, tt.description)
			}
		})
	}
}

func TestIPAddressValidator_IsEmbeddedInString(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name     string
		match    string
		line     string
		embedded bool
	}{
		{
			name:     "Standalone IP",
			match:    "10.0.0.1",
			line:     "server 10.0.0.1 running",
			embedded: false,
		},
		{
			name:     "IP preceded by letter",
			match:    "10.0.0.1",
			line:     "abc10.0.0.1 text",
			embedded: true,
		},
		{
			name:     "IP followed by letter",
			match:    "10.0.0.1",
			line:     "text 10.0.0.1abc",
			embedded: true,
		},
		{
			name:     "IP at start of line",
			match:    "10.0.0.1",
			line:     "10.0.0.1 is the address",
			embedded: false,
		},
		{
			name:     "IP at end of line",
			match:    "10.0.0.1",
			line:     "address is 10.0.0.1",
			embedded: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := v.isEmbeddedInString(tt.match, tt.line)
			if result != tt.embedded {
				t.Errorf("isEmbeddedInString(%q, %q) = %v, want %v",
					tt.match, tt.line, result, tt.embedded)
			}
		})
	}
}

func TestIPAddressValidator_CleanIPAddress(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "Plain IP", input: "10.0.0.1", expected: "10.0.0.1"},
		{name: "CIDR notation", input: "10.0.0.0/8", expected: "10.0.0.0"},
		{name: "IP with spaces", input: "  10.0.0.1  ", expected: "10.0.0.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := v.cleanIPAddress(tt.input)
			if result != tt.expected {
				t.Errorf("cleanIPAddress(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestIPAddressValidator_IsTestIP(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name   string
		ip     string
		isTest bool
	}{
		{name: "RFC 5737 TEST-NET-1", ip: "192.0.2.1", isTest: true},
		{name: "RFC 5737 TEST-NET-2", ip: "198.51.100.1", isTest: true},
		{name: "RFC 5737 TEST-NET-3", ip: "203.0.113.1", isTest: true},
		{name: "Loopback", ip: "127.0.0.1", isTest: true},
		{name: "Google DNS", ip: "8.8.8.8", isTest: true},
		{name: "Cloudflare DNS", ip: "1.1.1.1", isTest: true},
		{name: "Regular public IP", ip: "172.217.14.206", isTest: false},
		{name: "Regular public IP 2", ip: "54.239.28.85", isTest: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := v.isTestIP(tt.ip)
			if result != tt.isTest {
				t.Errorf("isTestIP(%s) = %v, want %v", tt.ip, result, tt.isTest)
			}
		})
	}
}

func TestIPAddressValidator_IsPrivateIP(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name      string
		ip        string
		isPrivate bool
	}{
		{name: "10.x range", ip: "10.0.0.1", isPrivate: true},
		{name: "172.16.x range", ip: "172.16.0.1", isPrivate: true},
		{name: "172.31.x range", ip: "172.31.255.255", isPrivate: true},
		{name: "192.168.x range", ip: "192.168.1.1", isPrivate: true},
		{name: "Public IP", ip: "172.217.14.206", isPrivate: false},
		{name: "Loopback is not private", ip: "127.0.0.1", isPrivate: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := v.isPrivateIP(tt.ip)
			if result != tt.isPrivate {
				t.Errorf("isPrivateIP(%s) = %v, want %v", tt.ip, result, tt.isPrivate)
			}
		})
	}
}

func TestIPAddressValidator_IsMulticastIP(t *testing.T) {
	v := NewValidator()

	tests := []struct {
		name        string
		ip          string
		isMulticast bool
	}{
		{name: "Multicast start", ip: "224.0.0.1", isMulticast: true},
		{name: "Multicast end", ip: "239.255.255.255", isMulticast: true},
		{name: "Non-multicast", ip: "172.217.14.206", isMulticast: false},
		{name: "Private", ip: "10.0.0.1", isMulticast: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := v.isMulticastIP(tt.ip)
			if result != tt.isMulticast {
				t.Errorf("isMulticastIP(%s) = %v, want %v", tt.ip, result, tt.isMulticast)
			}
		})
	}
}

// TestIPAddressValidator_BareIPv4ContextSignal is a regression test for the
// IPv4 over-matching false positive: a context-free dotted-decimal that happens
// to be a routable public IPv4 (a software version "5.4.36.180", pi digits
// "3.14.15.92", an arbitrary tuple "11.22.33.44") scored 100 (HIGH). Such bare
// IPv4 with no corroborating signal is now capped below HIGH, while a real IP
// carrying an IP keyword or a port/CIDR suffix stays HIGH.
func TestIPAddressValidator_BareIPv4ContextSignal(t *testing.T) {
	v := NewValidator()

	// No IP context: must surface BELOW the HIGH (>=90) bucket.
	bare := []string{
		"upgraded to 5.4.36.180 today",
		"tuple 11.22.33.44 in the dataset",
		"pi digits 3.14.15.92 approx",
	}
	for _, line := range bare {
		matches, err := v.ValidateContent(line, "test.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, m := range matches {
			if m.Confidence >= 90 {
				t.Errorf("context-free dotted-decimal in %q should be < HIGH, got %.1f", line, m.Confidence)
			}
		}
	}

	// Corroborating signal present (keyword or port/CIDR): must stay HIGH.
	withSignal := []string{
		"connection to server 172.217.14.206 established", // keyword "server"
		"network endpoint 54.239.28.85 configured",        // keyword "endpoint"/"network"
		"backend 13.52.11.22:8080 responded",              // port suffix
		"route 13.52.11.22/24 added",                      // CIDR suffix
	}
	for _, line := range withSignal {
		matches, err := v.ValidateContent(line, "test.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(matches) == 0 {
			t.Errorf("expected detection for %q", line)
			continue
		}
		var best float64
		for _, m := range matches {
			if m.Confidence > best {
				best = m.Confidence
			}
		}
		if best < 90 {
			t.Errorf("IP with corroborating signal in %q should stay HIGH, got %.1f", line, best)
		}
	}
}

// TestIPAddressValidator_CompressedIPv6 is a regression test for the compressed-IPv6
// matching bug: the old pattern captured only the "::suffix" fragment of a real
// compressed address (e.g. "::1111" out of "2606:4700:4700::1111"), which the
// embedded-string guard then dropped, so essentially all public IPv6 was missed.
// We assert the FULL address is detected (not a truncated fragment) and that
// non-IPv6 "::" constructs and IPv6 documentation ranges are not surfaced.
func TestIPAddressValidator_CompressedIPv6(t *testing.T) {
	v := NewValidator()

	// Real public compressed IPv6 — must be detected, and the reported Text must
	// be the entire address (the bug truncated it to a fragment).
	publicV6 := []string{
		"2606:4700:4700::1111",     // Cloudflare
		"2a00:1450:4001:81b::200e", // Google
		"2001:4860:4860::8888",     // Google DNS
		"2607:f8b0:4005:80b::200e",
	}
	for _, ip := range publicV6 {
		content := "connecting to host " + ip + " over ipv6"
		matches, err := v.ValidateContent(content, "test.txt")
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", ip, err)
		}
		found := false
		for _, m := range matches {
			if m.Text == ip {
				found = true
				break
			}
		}
		if !found {
			got := make([]string, 0, len(matches))
			for _, m := range matches {
				got = append(got, m.Text)
			}
			t.Errorf("expected full compressed IPv6 %q to be detected, got matches %v", ip, got)
		}
	}

	// Must NOT surface: non-IPv6 "::" tokens (code/namespace separators) and the
	// IPv6 documentation prefix 2001:db8::/32 (RFC 3849), which isSensitiveIP filters.
	negatives := []struct {
		name    string
		content string
	}{
		{"C++ scope resolution", "calling std::vector::push_back here"},
		{"AWS CFN resource type", "Type: AWS::EC2::Instance in template"},
		{"IPv6 documentation prefix", "example 2001:db8::ff00:42:8329 from the RFC"},
	}
	for _, tt := range negatives {
		t.Run(tt.name, func(t *testing.T) {
			matches, err := v.ValidateContent(tt.content, "test.txt")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(matches) > 0 {
				got := make([]string, 0, len(matches))
				for _, m := range matches {
					got = append(got, m.Text)
				}
				t.Errorf("expected no IPv6 detection for %q, got %v", tt.content, got)
			}
		})
	}
}

// TestIPAddressValidator_DocIPv6ZeroPadded is a regression test for M16: the
// RFC 3849 documentation prefix was filtered by a textual "2001:db8:" prefix
// check, which missed the canonical zero-padded form "2001:0db8:...". Now
// filtered via parsed net.IPNet membership.
func TestIPAddressValidator_DocIPv6ZeroPadded(t *testing.T) {
	v := NewValidator()
	for _, line := range []string{
		"doc 2001:0db8:85a3:0000:0000:8a2e:0370:7334 here", // zero-padded
		"compressed 2001:db8::1 here",                      // canonical compressed
	} {
		matches, err := v.ValidateContent(line, "test.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(matches) > 0 {
			t.Errorf("RFC 3849 documentation IPv6 should be filtered for %q, got %d matches", line, len(matches))
		}
	}
}

// TestIPAddressValidator_FullFormHexTupleNotHigh is a regression test for M17:
// a full-form 8-group hex tuple (MAC-like or arbitrary hex) parses as valid
// IPv6 and scored 100 with no context. It must now be capped below HIGH, while
// a compressed public IPv6 with context stays HIGH.
func TestIPAddressValidator_FullFormHexTupleNotHigh(t *testing.T) {
	v := NewValidator()
	for _, line := range []string{
		"mac 12:34:56:78:90:ab:cd:ef here",
		"hex 2024:1234:5678:90ab:cdef:1111:2222:3333 token",
	} {
		matches, err := v.ValidateContent(line, "test.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, m := range matches {
			if m.Confidence >= 90 {
				t.Errorf("context-free full-form hex tuple should be < HIGH for %q, got %.1f", line, m.Confidence)
			}
		}
	}
	// Compressed public IPv6 with a keyword stays HIGH.
	matches, _ := v.ValidateContent("endpoint 2606:4700:4700::1111 online", "test.txt")
	var best float64
	for _, m := range matches {
		if m.Confidence > best {
			best = m.Confidence
		}
	}
	if best < 90 {
		t.Errorf("compressed public IPv6 with context should stay HIGH, got %.1f", best)
	}
}

// TestIPAddressValidator_LowSeverityFindings covers four LOW-severity fixes:
// L13 5+-octet dotted sequences don't leak their leading IPv4; L14 CGNAT /
// benchmark ranges are non-sensitive; L15 single-host test IPs match exactly
// (not by prefix); L16 context keywords match whole words.
func TestIPAddressValidator_LowSeverityFindings(t *testing.T) {
	v := NewValidator()

	// L13: a 5+-octet dotted sequence must not surface its leading four octets.
	if m, _ := v.ValidateContent("ref 40.71.74.0.99 here", "test.txt"); len(m) > 0 {
		t.Errorf("L13: 5-octet sequence should not yield an IP match, got %d", len(m))
	}

	// L14: CGNAT (RFC 6598) and benchmarking (RFC 2544) are not sensitive.
	for _, line := range []string{"host 100.64.1.1 connected", "bench 198.18.0.5 ran"} {
		if m, _ := v.ValidateContent(line, "test.txt"); len(m) > 0 {
			t.Errorf("L14: non-sensitive range in %q should be filtered, got %d", line, len(m))
		}
	}

	// L15: a real public IP adjacent to a single-host test IP value must still
	// surface (prefix matching previously suppressed 1.1.1.10-1.1.1.199 etc.).
	if v.isTestIP("8.8.8.88") {
		t.Error("L15: 8.8.8.88 is a real IP, not the test host 8.8.8.8")
	}
	if v.isTestIP("1.1.1.123") {
		t.Error("L15: 1.1.1.123 is a real IP, not the test host 1.1.1.1")
	}
	// The exact test hosts are still classified as test IPs.
	for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
		if !v.isTestIP(ip) {
			t.Errorf("L15: %s should still be a known test IP", ip)
		}
	}

	// L16: a public IP near prose containing a substring of a negative keyword
	// ("nullable" contains "null") should not be demoted out of HIGH.
	matches, _ := v.ValidateContent("the nullable server 13.52.11.22 responded", "test.txt")
	var best float64
	for _, m := range matches {
		if m.Confidence > best {
			best = m.Confidence
		}
	}
	if best < 90 {
		t.Errorf("L16: 'nullable' should not demote a real IP below HIGH, got %.1f", best)
	}
}

// findKeywords returns a list of keywords found in the context
func (v *Validator) findKeywords(context detector.ContextInfo, keywords []string) []string {
	var sb strings.Builder
	sb.WriteString(context.BeforeText)
	sb.WriteString(" ")
	sb.WriteString(context.FullLine)
	sb.WriteString(" ")
	sb.WriteString(context.AfterText)
	fullContext := strings.ToLower(sb.String())

	var found []string
	for _, keyword := range keywords {
		if ipContainsKeyword(fullContext, keyword) {
			found = append(found, keyword)
		}
	}

	return found
}

// hasIPContextSignalAt is the hot-path equivalent of hasIPContextSignal.
//
// The keyword half of the signal (does the line contain ANY positive IP
// keyword?) is line-global, so the caller computes it ONCE per line and passes
// it as lineHasPositiveKeyword — this avoids re-scanning a megabyte line for all
// positive keywords on every match, which was the dominant O(n^2) cost. The
// remaining half — a port (":8080") or CIDR ("/24") suffix immediately after the
// address — is match-specific and is tested against the bounded slice starting
// at the match's real end offset (the original used strings.Index's first
// occurrence; the true offset is identical on normal input and strictly more
// correct on duplicated tokens). The suffix regexes are ^-anchored, so the
// MatchString call only inspects the start of the slice, not its whole length.
func (v *Validator) hasIPContextSignalAt(lineHasPositiveKeyword bool, line string, matchEnd int) bool {
	if lineHasPositiveKeyword {
		return true
	}
	return hasStructuralSuffixAt(line, matchEnd)
}

// isEmbeddedInString checks if an IP address match is embedded within a longer alphanumeric string
// This helps filter out false positives like "AWS::EC2::Instance" where "::EC2" matches IPv6 pattern
func (v *Validator) isEmbeddedInString(match, line string) bool {
	matchIndex := strings.Index(line, match)
	if matchIndex == -1 {
		return false
	}

	// Check character before the match
	if matchIndex > 0 {
		charBefore := line[matchIndex-1]
		// If the character before is alphanumeric, this IP is embedded in a longer string
		if (charBefore >= 'a' && charBefore <= 'z') ||
			(charBefore >= 'A' && charBefore <= 'Z') ||
			(charBefore >= '0' && charBefore <= '9') {
			return true
		}
	}

	// Check character after the match
	matchEnd := matchIndex + len(match)
	if matchEnd < len(line) {
		charAfter := line[matchEnd]
		// If the character after is alphanumeric, this IP is embedded in a longer string
		if (charAfter >= 'a' && charAfter <= 'z') ||
			(charAfter >= 'A' && charAfter <= 'Z') ||
			(charAfter >= '0' && charAfter <= '9') {
			return true
		}
	}

	// For a dotted-decimal IPv4 match, a '.' immediately before or after means the
	// match is the leading/trailing four octets of a LONGER dotted sequence (e.g.
	// "40.71.74.0" extracted from "40.71.74.0.99") — not a standalone IP. The
	// previous alnum-only check missed this because '.' is not alphanumeric.
	if strings.Contains(match, ".") && !strings.Contains(match, ":") {
		if matchIndex > 0 && line[matchIndex-1] == '.' {
			return true
		}
		if matchEnd < len(line) && line[matchEnd] == '.' {
			return true
		}
	}

	return false
}
