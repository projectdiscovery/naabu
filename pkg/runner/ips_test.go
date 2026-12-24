package runner

import (
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	fileutil "github.com/projectdiscovery/utils/file"
	"github.com/stretchr/testify/require"
)

func TestParseExcludedIps(t *testing.T) {
	tmpFileName, err := fileutil.GetTempFileName()
	require.Nil(t, err)
	expectedIpsFromCLI := []string{"8.8.8.0/24", "7.7.7.7"}
	expectedIpsFromFile := []string{"10.10.10.0/24", "192.168.1.0/24"}
	require.Nil(t, os.WriteFile(tmpFileName, []byte(strings.Join(expectedIpsFromFile, "\n")), 0755))
	expected := append(expectedIpsFromCLI, expectedIpsFromFile...)

	r, err := NewRunner(&Options{})
	require.Nil(t, err)

	actual, err := r.parseExcludedIps(&Options{
		ExcludeIps:     strings.Join(expectedIpsFromCLI, ","),
		ExcludeIpsFile: tmpFileName,
	})
	require.Nil(t, err)
	require.Equal(t, expected, actual)

	defer func() {
		if err := os.RemoveAll(tmpFileName); err != nil {
			log.Printf("could not remove test file: %s\n", err)
		}
	}()
}

func TestParseExcludedIpsTargetForms(t *testing.T) {
	r, err := NewRunner(&Options{})
	require.Nil(t, err)

	actual, err := r.parseExcludedIps(&Options{
		ExcludeIps: "http://7.7.7.7/path, https://8.8.8.8:8443,9.9.9.9:80,[2001:db8::1],[2001:db8::2]:443",
	})
	require.Nil(t, err)
	require.Equal(t, []string{"7.7.7.7", "8.8.8.8", "9.9.9.9", "2001:db8::1", "2001:db8::2"}, actual)
}

func TestParseExcludedIpsSkipsBlankEntries(t *testing.T) {
	file := filepath.Join(t.TempDir(), "exclude.txt")
	require.NoError(t, os.WriteFile(file, []byte("1.1.1.1\n\n10.0.0.0/8\n  \n"), 0o600))

	r, err := NewRunner(&Options{})
	require.NoError(t, err)

	actual, err := r.parseExcludedIps(&Options{ExcludeIps: "7.7.7.7, 8.8.8.8,", ExcludeIpsFile: file})
	require.NoError(t, err)
	require.Equal(t, []string{"7.7.7.7", "8.8.8.8", "1.1.1.1", "10.0.0.0/8"}, actual)
}

func TestParseExcludedIpsASN(t *testing.T) {
	orig := asnData
	t.Cleanup(func() { asnData = orig })
	asnData = func(value string) ([]*asnmap.Response, error) {
		if value != "AS64500" {
			return nil, errors.New("unknown asn " + value)
		}
		return []*asnmap.Response{
			{FirstIp: "192.0.2.0", LastIp: "192.0.2.255"},
			{FirstIp: "2001:db8::", LastIp: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
		}, nil
	}

	r, err := NewRunner(&Options{ExcludeIps: "AS64500,7.7.7.7"})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	actual, err := r.parseExcludedIps(r.options)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.0/24", "2001:db8::/32", "7.7.7.7"}, actual)
	require.True(t, r.isExcluded("192.0.2.10"))
	require.True(t, r.isExcluded("2001:db8::1"))
	require.False(t, r.isExcluded("198.51.100.1"))

	_, err = r.parseExcludedIps(&Options{ExcludeIps: "AS64501"})
	require.ErrorContains(t, err, "unknown asn AS64501")

	// A URL whose host looks like an ASN is a hostname, not an ASN.
	_, err = r.parseExcludedIps(&Options{ExcludeIps: "https://as64500/"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "unknown asn")
}

func TestIsExcluded(t *testing.T) {
	r, err := NewRunner(&Options{})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck
	require.False(t, r.isExcluded("10.0.0.1"), "nothing is excluded without an exclude list")

	r, err = NewRunner(&Options{ExcludeIps: "10.0.0.0/30,192.168.1.1,2001:db8::/126"})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	tests := map[string]bool{
		"10.0.0.0":    true,
		"10.0.0.3":    true,
		"10.0.0.4":    false,
		"192.168.1.1": true,
		"192.168.1.2": false,
		"2001:db8::3": true,
		"2001:db8::4": false,
	}
	for ip, want := range tests {
		require.Equal(t, want, r.isExcluded(ip), ip)
	}
}

func TestIsExcludedNonUnicast(t *testing.T) {
	r, err := NewRunner(&Options{})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	tests := map[string]bool{
		"0.0.0.0":         true,
		"0.0.0.1":         true,
		"224.0.0.1":       true,
		"239.255.255.250": true,
		"240.0.0.1":       true,
		"255.255.255.255": true,
		"::":              true,
		"ff02::1":         true,
		"10.0.0.1":        false,
		"127.0.0.1":       false,
		"169.254.169.254": false,
		"192.168.1.1":     false,
		"8.8.8.8":         false,
		"::1":             false,
		"fe80::1":         false,
		"2606:4700::1111": false,
	}
	for ip, want := range tests {
		require.Equal(t, want, r.isExcluded(ip), ip)
	}
}

func TestIsIpOrCidr(t *testing.T) {
	valid := []string{"1.1.1.1", "2.2.2.2", "1.1.1.0/24"}
	invalid := []string{"1.1.1.1.1", "a.a.a.a", "77"}
	for _, validItem := range valid {
		require.True(t, isIpOrCidr(validItem))
	}
	for _, invalidItem := range invalid {
		require.False(t, isIpOrCidr(invalidItem))
	}
}

// Helper function for the following 3 tests
func testIps(testIps []string) func() ([]*net.IPNet, []string) {
	ips := []*net.IPNet{}

	for _, ip := range testIps {
		_, net, _ := net.ParseCIDR(ip)
		ips = append(ips, net)
	}

	return func() ([]*net.IPNet, []string) {
		return ips, []string{}
	}
}

func TestIpV4Only(t *testing.T) {
	ips := []string{"1.1.1.1/32", "2.2.2.2/32", "1.1.1.0/24", "fe80::623e:5fff:fe76:7d82/64", "100.121.237.116/32", "fd7a:115c:a1e0::fb01:ed74/48"}

	r, err := NewRunner(&Options{
		IPVersion: []string{"4"},
	})
	require.Nil(t, err)

	targets, targetsV4, targetsV6, _, err := r.GetTargetIps(testIps(ips))
	require.Nil(t, err)
	require.Equal(t, targets, targetsV4)
	require.Empty(t, targetsV6)
}

func TestIpV6Only(t *testing.T) {
	ips := []string{"1.1.1.1/32", "2.2.2.2/32", "1.1.1.0/24", "fe80::623e:5fff:fe76:7d82/64", "100.121.237.116/32", "fd7a:115c:a1e0::fb01:ed74/48"}

	r, err := NewRunner(&Options{
		IPVersion: []string{"6"},
	})
	require.Nil(t, err)

	targets, targetsV4, targetsV6, _, err := r.GetTargetIps(testIps(ips))
	require.Nil(t, err)
	require.Equal(t, targets, targetsV6)
	require.Empty(t, targetsV4)
}

func TestIpV4AndV6(t *testing.T) {
	ips := []string{"1.1.1.1/32", "2.2.2.2/32", "1.1.1.0/24", "fe80::623e:5fff:fe76:7d82/64", "100.121.237.116/32", "fd7a:115c:a1e0::fb01:ed74/48"}

	r, err := NewRunner(&Options{
		IPVersion: []string{"4", "6"},
	})
	require.Nil(t, err)

	targets, targetsV4, targetsV6, _, err := r.GetTargetIps(testIps(ips))
	expected := append(targetsV4, targetsV6...)

	require.Nil(t, err)
	require.EqualValues(t, expected, targets)
}
