package runner

import (
	"net"
	"sync"
	"testing"
	"time"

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
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}

	states := r.computePortStates(result.NewResult())

	require.Len(t, states.silent, 1, "the silent range is kept once, not per address")
	require.Empty(t, states.known, "no host in it produced a result")
	for _, ip := range []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		s := stateOf(t, states, ip)
		require.Equal(t, 1, s.filtered, "host %s was probed once and never answered", ip)
		require.Empty(t, s.closed)
	}
}

// A host that did answer keeps its own counts: the re-stream must not overwrite
// the closed ports recorded for it.
func TestPortStatesKeepsAnsweredHosts(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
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

	require.Len(t, stateOf(t, states, "192.0.2.1").closed, 1, "the recorded closed port should survive")
	require.Equal(t, 0, stateOf(t, states, "192.0.2.1").filtered, "both probed ports answered")
	require.Equal(t, 2, stateOf(t, states, "192.0.2.2").filtered, "a silent host is filtered on every probed port")
}

// A -port-threshold host is skipped before every port is probed. --verify can
// then drop the open port that seeded it in the result, leaving it with no entry
// at all. The replay must not fill that gap with "every probed port filtered":
// its remaining ports were never sent.
func TestPortStatesSkippedHostStaysUnknown(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
		{Port: 443, Protocol: protocol.TCP},
	}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}

	// 192.0.2.1 was stopped by the threshold and its verified-open port dropped.
	scanResults := result.NewResult()
	scanResults.AddSkipped("192.0.2.1")

	states := r.computePortStates(scanResults)

	_, reported := states.state("192.0.2.1")
	require.True(t, reported)
	require.Equal(t, -1, stateOf(t, states, "192.0.2.1").filtered, "a skipped host's unprobed ports are unknown, not filtered")
	require.Equal(t, 2, stateOf(t, states, "192.0.2.2").filtered, "an ordinary silent host is still fully filtered")
}

// -max-runtime stops the send phase partway. The targets it never reached were
// not probed at all, so they must stay absent rather than being reported as
// filtered on every configured port.
func TestPortStatesIncompleteScanReportsNoFilteredHosts(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}
	// A scan that stopped early never sets scanFinished.

	scanResults := result.NewResult()
	scanResults.AddClosedPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})

	states := r.computePortStates(scanResults)

	require.Len(t, states.known, 1, "only the host that actually answered is reported")
	require.Len(t, stateOf(t, states, "192.0.2.1").closed, 1, "closed ports found before the stop are still reported")
	require.Equal(t, -1, stateOf(t, states, "192.0.2.1").filtered, "an incomplete scan cannot tell filtered from unprobed")
}

// A resumed run starts at a checkpoint index. The checkpoint carries no earlier
// answers, so a host it skipped would look silent; the filtered count stays
// unknown for the whole run instead.
func TestPortStatesResumedCheckpointUnknown(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.options.ResumeCfg = &ResumeCfg{Index: 64, Seed: 1234, resumed: true}
	r.enableFilteredCount(nil)

	require.False(t, r.countFiltered.Load(), "a run that skipped hosts cannot count filtered ports")

	r.scanFinished.Store(true)
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}
	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}

	states := r.computePortStates(result.NewResult())
	require.Empty(t, states.known, "without a derived count only hosts that answered are reported")
	require.Empty(t, states.silent, "a resumed run replayed no range")
	require.Empty(t, states.overrides, "a resumed run kept no per-host count")
}

// A probe that failed on this machine never reached the target. That host was
// not tested, so its ports are unknown rather than filtered.
func TestPortStatesLocalFailureHostUnknown(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}
	r.unknownCoverage.Store("192.0.2.1", struct{}{})

	states := r.computePortStates(result.NewResult())

	require.Equal(t, -1, stateOf(t, states, "192.0.2.1").filtered, "the probe never left this machine")
	require.Equal(t, 1, stateOf(t, states, "192.0.2.2").filtered, "an ordinary silent host is still filtered")
}

// A checkpoint can carry a retry count instead of an index: the passes before it
// were never probed by this run, so the counts stay unknown for that too.
func TestPortStatesResumedRetryUnknown(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.options.ResumeCfg = &ResumeCfg{Retry: 1, resumed: true}
	r.enableFilteredCount(nil)

	require.False(t, r.countFiltered.Load(), "a resumed run cannot count filtered ports")
}

// --verify drops the open ports it could not confirm, which removes the host
// from the result. It answered, so it must not be reported as filtered.
func TestPortStatesVerifyDroppedHostUnknown(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}
	r.verifyDroppedHosts.Store("192.0.2.1", struct{}{})

	states := r.computePortStates(result.NewResult())

	require.Equal(t, -1, stateOf(t, states, "192.0.2.1").filtered, "the port answered before verification")
	require.Equal(t, 1, stateOf(t, states, "192.0.2.2").filtered, "an ordinary silent host is still filtered")
}

// A reused Runner hands the next enumeration the same result object, so the
// memoized view has to be dropped with the other per-enumeration state.
func TestResetPortStatesCache(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	res := result.NewResult()
	res.AddClosedPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})
	require.Equal(t, 0, stateOf(t, r.portStates(res), "192.0.2.1").filtered, "the completed scan probed its one port")

	// The next enumeration interrupted itself: same result object, new state.
	r.resetPortStatesCache()
	r.scanFinished.Store(false)
	require.Equal(t, -1, stateOf(t, r.portStates(res), "192.0.2.1").filtered, "the cached view must not outlive the scan that built it")
}

// An SDK caller can fill ResumeCfg directly instead of loading a resume file,
// so the gate has to look at the checkpoint values, not only at the flag the
// file loader sets.
func TestPortStatesSDKCheckpointUnknown(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true
	r.options.ResumeCfg = &ResumeCfg{Index: 32}
	r.enableFilteredCount(nil)
	require.False(t, r.countFiltered.Load(), "an index set by hand skips hosts too")

	r2, err := NewRunner(&Options{
		Host:      []string{"192.0.2.1"},
		Ports:     "80",
		ScanType:  ConnectScan,
		IPVersion: []string{"4"},
		PortState: true,
		ResumeCfg: &ResumeCfg{Retry: 1},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = r2.Close() })
	r2.enableFilteredCount(nil)
	require.False(t, r2.countFiltered.Load(), "a retry already behind the run skips whole passes")
}

// A raw SYN that fails to send was consumed without reaching the target, so the
// host's coverage is unknown and it keeps no derived count.
func TestPortStatesFailedSendIsUnknownCoverage(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"4"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("192.0.2.0/30")
	require.NoError(t, err)
	r.scanTargets4 = []*net.IPNet{network}
	r.unknownCoverage.Store("192.0.2.1", struct{}{})

	states := r.computePortStates(result.NewResult())
	require.Equal(t, -1, stateOf(t, states, "192.0.2.1").filtered, "the SYN never left this machine")
	require.Equal(t, 1, stateOf(t, states, "192.0.2.2").filtered)
}

// Without a derived filtered count nothing reads the coverage records, so a
// failed probe must not fill a map nobody will look at.
func TestUnknownCoverageOnlyRecordedForPortState(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = false
	r.recordUnknownCoverage("192.0.2.1")
	require.False(t, r.hadUnknownProbes("192.0.2.1"), "no record is kept for a flag that is off")

	r.options.PortState = true
	r.options.Proxy = "socks5://127.0.0.1:1080"
	r.enableFilteredCount(nil)
	r.recordUnknownCoverage("192.0.2.2")
	require.False(t, r.hadUnknownProbes("192.0.2.2"), "no record is kept when no filtered count is derived")

	r2 := newConnectRunner(t)
	r2.options.PortState = true
	r2.enableFilteredCount(nil)
	r2.recordUnknownCoverage("192.0.2.3")
	require.True(t, r2.hadUnknownProbes("192.0.2.3"))
}

// The send phase gets an address count of 0 for an IPv6 /64 or wider, so it
// probes nothing there. The replay must skip such a target at once instead of
// walking every address in it.
func TestPortStatesSkipsTargetWithZeroAddressCount(t *testing.T) {
	r := newConnectRunner(t)
	r.countFiltered.Store(true)
	r.scanFinished.Store(true)
	r.options.PortState = true
	r.options.IPVersion = []string{"6"}
	r.scanner.Ports = []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	_, network, err := net.ParseCIDR("2001:db8::/64")
	require.NoError(t, err)
	r.scanTargets6 = []*net.IPNet{network}

	done := make(chan *portStatesView, 1)
	go func() { done <- r.computePortStates(result.NewResult()) }()
	select {
	case states := <-done:
		require.Empty(t, states.known, "no probe was sent to the /64, so no host is reported")
		require.Empty(t, states.silent, "no probe was sent to the /64, so nothing is replayed")
	case <-time.After(5 * time.Second):
		t.Fatal("the replay walked the /64 instead of skipping it")
	}
}

// The raw SYN drop hook runs on the transport worker while RunEnumeration
// decides whether filtered counts are derived. Run with -race.
func TestRecordUnknownCoverageWhileEnablingFilteredCount(t *testing.T) {
	r := newConnectRunner(t)
	r.options.PortState = true

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			r.recordUnknownCoverage("192.0.2.1")
		}
	}()
	for i := 0; i < 100; i++ {
		r.enableFilteredCount(nil)
	}
	wg.Wait()
	require.True(t, r.countFiltered.Load())
}
