package runner

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/require"
)

var portHTTP = &port.Port{Port: 80, Protocol: protocol.TCP}

func newProbeRunner(t *testing.T, options *Options) *Runner {
	t.Helper()
	r, err := NewRunner(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// recordProbes makes r collect the raw probes it queues, as ip:port, instead
// of sending them.
func recordProbes(r *Runner) *[]string {
	probes := &[]string{}
	r.enqueueRaw = func(ip string, p *port.Port) {
		*probes = append(*probes, net.JoinHostPort(ip, strconv.Itoa(p.Port)))
	}
	return probes
}

func parseTargets(t *testing.T, cidr string) []*net.IPNet {
	t.Helper()
	_, network, err := net.ParseCIDR(cidr)
	require.NoError(t, err)
	return []*net.IPNet{network}
}

// smartScanFastPath runs the fast SYN path of smart scan for p on cidr and
// returns the raw probes it queued. IPv6 targets leave the fast sender before
// it is used, so a zero sender does.
func smartScanFastPath(t *testing.T, r *Runner, p *port.Port, cidr string) []string {
	t.Helper()
	targets := parseTargets(t, cidr)
	probes := recordProbes(r)
	r.scanSinglePortOnTargets(context.Background(), targets, buildTargetIndex(targets), p,
		mapcidr.AddressCountIpnet(targets[0]), true, &SYNSender{}, newPacer(0), 1)
	return *probes
}

func TestSmartScanFastPathProbesOnlyIPv6AddressesNotExcluded(t *testing.T) {
	r := newProbeRunner(t, &Options{ExcludeIps: "2001:db8::/127"})

	probes := smartScanFastPath(t, r, portHTTP, "2001:db8::/126")

	require.ElementsMatch(t, []string{"[2001:db8::2]:80", "[2001:db8::3]:80"}, probes)
}

func TestSmartScanFastPathSkipsIPv6HostOverPortThreshold(t *testing.T) {
	const hostOverThreshold = "2001:db8::1"
	r := newProbeRunner(t, &Options{PortThreshold: 1})
	r.scanner.ScanResults.AddPort(hostOverThreshold, &port.Port{Port: 22, Protocol: protocol.TCP})

	probes := smartScanFastPath(t, r, portHTTP, "2001:db8::/127")

	require.Equal(t, []string{"[2001:db8::]:80"}, probes)
	require.True(t, r.scanner.ScanResults.HasSkipped(hostOverThreshold), "the host is not marked as skipped")
}

func TestSmartScanFastPathDoesNotProbeOpenIPv6PortAgain(t *testing.T) {
	const hostWithPortOpen = "2001:db8::1"
	r := newProbeRunner(t, &Options{})
	r.scanner.ScanResults.AddPort(hostWithPortOpen, portHTTP)

	probes := smartScanFastPath(t, r, portHTTP, "2001:db8::/127")

	require.Equal(t, []string{"[2001:db8::]:80"}, probes)
}
