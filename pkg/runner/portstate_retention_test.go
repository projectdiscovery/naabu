package runner

import (
	"net"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/stretchr/testify/require"
)

// A silent IPv4 /8 used to put one map entry per address in the -port-state
// view, 16.8 million of them before the first line of output. The range is kept
// once instead, and its addresses are expanded as they are written.
func TestSilentRangeIsKeptOnceNotPerAddress(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}

	states := r.computePortStates(result.NewResult())

	require.Empty(t, states.known, "no host in the range answered")
	require.Len(t, states.silent, 1, "the whole range is one entry")
	require.Empty(t, states.overrides)
	require.Equal(t, 1, states.silent[0].filtered)
}

// The fast path above must not change what is reported: a host inside a silent
// range that never had its probes leave this machine keeps an unknown count,
// while the rest of the range keeps the full one.
func TestSilentRangeKeepsUnknownProbeHostsApart(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}, {Port: 443, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/24")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}
	r.recordUnknownCoverage("192.0.2.7")

	states := r.computePortStates(result.NewResult())

	require.Len(t, states.silent, 1, "the range is still one entry")
	require.Equal(t, -1, stateOf(t, states, "192.0.2.7").filtered, "a host whose probe never left is unknown")
	require.Equal(t, 2, stateOf(t, states, "192.0.2.8").filtered, "the rest of the range is fully filtered")
}
