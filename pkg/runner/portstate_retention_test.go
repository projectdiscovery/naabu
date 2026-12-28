package runner

import (
	"fmt"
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

// Without -exclude-cdn every host is allowed the full port list, so one count
// covers a silent target even when the list holds a port other than 80 and 443.
func TestSilentRangeIsUniformWithoutCDNExclusion(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.options.ExcludeCDN = false
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.scanner.Ports = []*port.Port{{Port: 22, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/24")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}

	states := r.computePortStates(result.NewResult())

	require.Len(t, states.silent, 1, "the whole target shares one count")
	require.Empty(t, states.overrides, "no host differs")
	require.Equal(t, 1, stateOf(t, states, "192.0.2.9").filtered)
}

// With -exclude-cdn the count depends on the host, so a target keeps no range
// and every address is stored on its own. Those overrides still have to reach
// the output: without a range to expand, they are the only record of the host.
func TestOverridesOutsideARangeAreReported(t *testing.T) {
	r := newConnectRunner(t)

	states := &portStatesView{
		known: map[string]hostPortStates{},
		overrides: map[string]hostPortStates{
			"192.0.2.1": {filtered: 1},
			"192.0.2.2": {filtered: -1},
		},
	}

	reported := map[string]int{}
	r.forEachPortState(states, func(ip string, s hostPortStates) { reported[ip] = s.filtered })

	require.Len(t, reported, 2, "an override with no range around it still reaches the output")
	require.Equal(t, 1, reported["192.0.2.1"])
	require.Equal(t, -1, reported["192.0.2.2"])
}

// A scan of many small targets keeps one range per target, and each of those
// hosts can carry an override. Reporting the overrides must not search every
// range for every one of them: the enumeration is linear in hosts plus ranges.
func TestOverridesAreNotSearchedAgainstEveryRange(t *testing.T) {
	r := newConnectRunner(t)

	const targets = 2000
	states := &portStatesView{
		known:     map[string]hostPortStates{},
		overrides: make(map[string]hostPortStates, targets),
	}
	for i := 0; i < targets; i++ {
		_, network, err := net.ParseCIDR(fmt.Sprintf("10.%d.%d.1/32", i/256, i%256))
		require.NoError(t, err)
		states.silent = append(states.silent, silentRange{target: network, filtered: 1})
		states.overrides[network.IP.String()] = hostPortStates{filtered: -1}
	}

	reported := 0
	r.forEachPortState(states, func(ip string, s hostPortStates) {
		reported++
		require.Equal(t, -1, s.filtered)
	})
	require.Equal(t, targets, reported, "every override is reported exactly once")
	require.Len(t, states.silent, targets, "one range per target")
	require.Empty(t, states.known, "no host of a range is kept on its own")
}

// One host with unknown probe coverage must not make the replay walk a silent
// target that does not contain it: the exception is selected per target, so the
// /8 is kept as a range and only the /32 that holds the host is visited.
func TestExceptionHostDoesNotMakeOtherTargetsWalk(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, wide, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	_, narrow, err := net.ParseCIDR("192.0.2.9/32")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{wide, narrow}
	r.recordUnknownCoverage("192.0.2.9")

	states := r.computePortStates(result.NewResult())

	require.Len(t, states.silent, 2, "both targets keep a range")
	require.Len(t, states.overrides, 1, "only the host that holds the exception is kept on its own")
	require.Equal(t, -1, stateOf(t, states, "192.0.2.9").filtered)
	require.Equal(t, 1, stateOf(t, states, "10.1.2.3").filtered, "the silent /8 keeps its count")
}

// A scan can have many targets and many exception hosts. Asking each target
// whether it holds one must not compare it against every host: the sorted set
// answers in a window, so the cost stays close to one search per target.
func TestExceptionSearchIsNotPerTargetAndPerHost(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	const targets = 2000
	for i := 0; i < targets; i++ {
		_, network, err := net.ParseCIDR(fmt.Sprintf("10.%d.%d.1/32", i/256, i%256))
		require.NoError(t, err)
		r.scanTargets4 = append(r.scanTargets4, network)
	}
	_, wide, err := net.ParseCIDR("192.0.2.0/24")
	require.NoError(t, err)
	r.scanTargets4 = append(r.scanTargets4, wide)
	for i := 1; i <= 254; i++ {
		r.recordUnknownCoverage(fmt.Sprintf("192.0.2.%d", i))
	}

	states := r.computePortStates(result.NewResult())

	require.Len(t, states.silent, targets+1, "every target keeps a range")
	require.Len(t, states.overrides, 254, "the wide target's hosts are kept on their own, not expanded into it")
	require.Equal(t, -1, stateOf(t, states, "192.0.2.9").filtered)
	require.Equal(t, 1, stateOf(t, states, "10.0.0.1").filtered, "a quiet target keeps its count")
}

// A host kept on its own outside every range is reported in address order, not
// in map order: with -exclude-cdn and a port outside 80/443 every silent host of
// the scan lands here, and the console lines have to read the same way on every
// run.
func TestOverridesOutsideRangesAreReportedInAddressOrder(t *testing.T) {
	r := newConnectRunner(t)

	states := &portStatesView{
		known:     map[string]hostPortStates{},
		overrides: map[string]hostPortStates{},
	}
	for _, ip := range []string{"192.0.2.10", "192.0.2.9", "192.0.2.100", "192.0.2.2"} {
		states.overrides[ip] = hostPortStates{filtered: -1}
	}

	var reported []string
	r.forEachPortState(states, func(ip string, _ hostPortStates) {
		reported = append(reported, ip)
	})
	require.Equal(t, []string{"192.0.2.2", "192.0.2.9", "192.0.2.10", "192.0.2.100"}, reported)
}
