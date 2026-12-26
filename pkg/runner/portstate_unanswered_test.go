package runner

import (
	"net"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/stretchr/testify/require"
)

// A host that answers nothing never enters the result, so before this it had no
// closed port to seed it and -port-state reported nothing at all for it, which
// is the one case the flag exists for: a firewall that drops every probe.
func TestPortStatesReportsFullyFilteredHost(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered = true
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}

	states := r.computePortStates(result.NewResult())

	require.Len(t, states, 4, "every probed host should be reported")
	for ip, s := range states {
		require.Equal(t, 1, s.filtered, "host %s was probed once and never answered", ip)
		require.Empty(t, s.closed)
	}
}

// A host that did answer keeps its own counts: the re-stream must not overwrite
// the closed ports recorded for it.
func TestPortStatesKeepsAnsweredHosts(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered = true
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
		{Port: 443, Protocol: protocol.TCP},
	}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}

	scanResults := result.NewResult()
	scanResults.AddClosedPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})
	scanResults.AddPort("192.0.2.1", &port.Port{Port: 443, Protocol: protocol.TCP})

	states := r.computePortStates(scanResults)

	require.Len(t, states["192.0.2.1"].closed, 1, "the recorded closed port should survive")
	require.Equal(t, 0, states["192.0.2.1"].filtered, "both probed ports answered")
	require.Equal(t, 2, states["192.0.2.2"].filtered, "a silent host is filtered on every probed port")
}
