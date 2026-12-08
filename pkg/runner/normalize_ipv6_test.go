package runner

import "testing"

// "[2001:db8::1]" is how IPv6 hosts are written in URLs and many lists; without
// a port it must reach the scanner as an IP, not be resolved as a hostname.
func TestNormalizeTargetBracketedIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"[2001:db8::1]":      "2001:db8::1",
		"[2001:db8::1]:8080": "[2001:db8::1]:8080",
		"2001:db8::1":        "2001:db8::1",
		"example.com":        "example.com",
	} {
		if got := normalizeTarget(in); got != want {
			t.Errorf("normalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}
