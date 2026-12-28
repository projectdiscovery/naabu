package runner

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"math"
	"net"
	"os"
	"sort"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
)

// Port states and reasons, named as nmap names them.
const (
	stateOpen     = "open"
	stateClosed   = "closed"
	stateFiltered = "filtered"
	reasonReset   = "reset"
	reasonNoReply = "no-response"
	// nmap lists a state port by port up to this many ports per host and
	// collapses it into a count above it.
	collapseThreshold = 25
)

// hostPortStates is what -port-state adds to a host: its closed ports and how
// many probed tcp ports never answered. filtered is -1 when it is unknown.
type hostPortStates struct {
	closed   []*port.Port
	filtered int
}

// silentRange is a run of addresses that answered nothing at all. Every address
// in it carries the same filtered count, so the view keeps the range instead of
// one entry per address: a silent IPv4 /8 would otherwise hold 16.8 million
// entries before the first line of output is written.
type silentRange struct {
	target   *net.IPNet
	filtered int
}

// portStatesView is the -port-state view of one scan: the hosts that produced a
// result, the ranges that answered nothing, and the addresses inside a range
// whose count differs from it, which is a host whose probes never left this
// machine or one that -port-threshold stopped early.
type portStatesView struct {
	known     map[string]hostPortStates
	silent    []silentRange
	overrides map[string]hostPortStates
	// walked counts the addresses the replay visited. It stays at zero for a
	// target whose hosts are kept as a range, which is the work this view
	// exists to avoid, and the tests read it to prove that.
	walked int
	// exceptionChecks counts the comparisons the per-target exception search
	// made, so a test can hold that search to a logarithmic cost per target.
	exceptionChecks int
}

// state returns the port states of one host.
func (v *portStatesView) state(ip string) (hostPortStates, bool) {
	if v == nil {
		return hostPortStates{}, false
	}
	if s, ok := v.known[ip]; ok {
		return s, true
	}
	if s, ok := v.overrides[ip]; ok {
		return s, true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return hostPortStates{}, false
	}
	for _, silent := range v.silent {
		if silent.target.Contains(parsed) {
			return hostPortStates{filtered: silent.filtered}, true
		}
	}
	return hostPortStates{}, false
}

// enableFilteredCount turns on the filtered count when every host was probed
// on the same port list. Smart scan picks ports per host, ip:port targets
// probe only their own port and a shard probes a slice of the (host, port)
// space, so any of them would make the count wrong.
func (r *Runner) enableFilteredCount(targetsWithPort []string) {
	// A resumed run starts from a checkpoint and never probes the hosts or the
	// retries before it, and the checkpoint carries no earlier answers: a host it
	// skipped would look silent. Both ways a checkpoint can be set are checked,
	// because an SDK caller can fill ResumeCfg directly instead of loading a file.
	resumed := r.startedAtCheckpoint
	if r.options.ResumeCfg != nil {
		r.options.ResumeCfg.RLock()
		resumed = resumed || r.options.ResumeCfg.resumed || r.options.ResumeCfg.Index != 0
		r.options.ResumeCfg.RUnlock()
	}
	r.countFiltered.Store(r.options.PortState && !r.options.SmartScan && len(targetsWithPort) == 0 && r.options.ShardTotal <= 1 &&
		// Through a proxy a failed dial cannot be told from a dead proxy, so
		// every target would look silent.
		r.options.Proxy == "" && !resumed)
}

// portStates returns the -port-state view of every host with an open or
// closed tcp port, keyed by ip. It is nil unless -port-state is set.
func (r *Runner) portStates(scanResults *result.Result) *portStatesView {
	if !r.options.PortState {
		return nil
	}
	r.portStatesMu.Lock()
	defer r.portStatesMu.Unlock()
	if r.portStatesFor != scanResults {
		r.portStatesCache = r.computePortStates(scanResults)
		r.portStatesFor = scanResults
	}
	return r.portStatesCache
}

func (r *Runner) computePortStates(scanResults *result.Result) *portStatesView {
	states := &portStatesView{
		known:     make(map[string]hostPortStates),
		overrides: make(map[string]hostPortStates),
	}
	for ip, ports := range scanResults.GetClosedPorts() {
		states.known[ip] = hostPortStates{closed: sortedPorts(ports), filtered: -1}
	}
	// A scan that did not run to completion leaves targets unprobed; replaying
	// them would report ports that were never sent as filtered.
	if !r.countFiltered.Load() || !r.scanFinished.Load() {
		return states
	}
	openCounts := scanResults.GetTCPPortCounts()
	for ip := range openCounts {
		if _, ok := states.known[ip]; !ok {
			states.known[ip] = hostPortStates{filtered: -1}
		}
	}
	allTCP, webTCP := r.probedTCPPorts()
	r.addUnansweredHosts(states, scanResults, allTCP, webTCP)
	for ip, s := range states.known {
		// -port-threshold stops probing a host early and a local dial failure
		// means the probe never left this machine, so neither host was tested on
		// every port and neither gets a count.
		if scanResults.HasSkipped(ip) || r.hadUnknownProbes(ip) {
			continue
		}
		probed := allTCP
		// Port 0 passes only for hosts the CDN rule leaves unrestricted.
		if !r.canIScanIfCDN(ip, &port.Port{}) {
			probed = webTCP
		}
		if answered := len(s.closed) + openCounts[ip]; probed >= answered {
			s.filtered = probed - answered
			states.known[ip] = s
		}
	}
	return states
}

// addUnansweredHosts records every probed host that produced no answer at all as
// fully filtered. A host that answers nothing never reaches the result, so
// without this its filtered ports were the one case -port-state stayed silent
// about: a firewall that drops every probe is exactly that host.
//
// The hosts are kept as the ranges they came from, one entry per target instead
// of one per address, because every address in a silent target carries the same
// count. An address that differs, because its probes never left this machine or
// -port-threshold stopped it early, is kept on its own.
func (r *Runner) addUnansweredHosts(states *portStatesView, scanResults *result.Result, allTCP, webTCP int) {
	if !r.sendPhaseCouldSize() {
		return
	}
	// A CDN rule makes the count depend on the host, so the target is walked and
	// each address keeps its own count. Without -exclude-cdn every host is
	// allowed the full list (see canIScanIfCDN), so one count covers the target
	// even when the list holds ports other than 80 and 443.
	uniform := allTCP == webTCP || !r.options.ExcludeCDN
	// A host that differs is collected once, so only the targets that hold one
	// are walked: a single unknown-probe host in a /32 must not make the replay
	// walk a silent /8 that holds none.
	exceptions := newExceptionSet(r.exceptionIPs(scanResults))
	for _, targets := range [][]*net.IPNet{r.scanTargets4, r.scanTargets6} {
		for _, target := range targets {
			// The send phase sizes a target by its address count in a signed
			// 64-bit integer, so a range of 2^63 addresses or more overflows it
			// and nothing is probed. Replaying such a target would report every
			// address in it as filtered although no probe was sent.
			if target == nil || !canReplayTarget(target) {
				continue
			}
			if uniform && !exceptions.holdsAny(states, target) {
				// One count for the whole target and nothing to except: the
				// range is kept without walking its addresses.
				if allTCP > 0 {
					states.silent = append(states.silent, silentRange{target: target, filtered: allTCP})
				}
				continue
			}
			stream, err := mapcidr.IPAddressesAsStream(target.String())
			if err != nil {
				continue
			}
			for ip := range stream {
				states.walked++
				if _, seen := states.known[ip]; seen {
					continue
				}
				count := allTCP
				// Port 0 passes only for hosts the CDN rule leaves unrestricted.
				if !r.canIScanIfCDN(ip, &port.Port{}) {
					count = webTCP
				}
				if count == 0 {
					continue
				}
				// -port-threshold stops probing a host early. --verify can then
				// drop the open port that would have seeded it here, and its
				// remaining ports were never probed: leave the count unknown
				// rather than calling every one of them filtered.
				if scanResults.HasSkipped(ip) || r.hadUnknownProbes(ip) {
					states.overrides[ip] = hostPortStates{filtered: -1}
					continue
				}
				if !uniform {
					states.overrides[ip] = hostPortStates{filtered: count}
				}
			}
			if uniform && allTCP > 0 {
				states.silent = append(states.silent, silentRange{target: target, filtered: allTCP})
			}
		}
	}
}

// exceptionIPs returns the hosts whose count differs from the rest of their
// target: a probe that never left this machine, a port --verify dropped, or a
// host -port-threshold stopped early.
func (r *Runner) exceptionIPs(scanResults *result.Result) []string {
	ips := scanResults.SkippedIPs()
	r.unknownCoverage.Range(func(key, _ interface{}) bool {
		if ip, ok := key.(string); ok {
			ips = append(ips, ip)
		}
		return true
	})
	r.verifyDroppedHosts.Range(func(key, _ interface{}) bool {
		if ip, ok := key.(string); ok {
			ips = append(ips, ip)
		}
		return true
	})
	return ips
}

// exceptionSet holds the hosts whose count differs from their target's, sorted
// so a target can ask whether it holds one without comparing every host: a scan
// of many targets and many exceptions would otherwise compare each target
// against each exception.
type exceptionSet struct {
	ips []net.IP
}

func newExceptionSet(hosts []string) exceptionSet {
	ips := make([]net.IP, 0, len(hosts))
	for _, host := range hosts {
		parsed := net.ParseIP(host)
		if parsed == nil {
			continue
		}
		ips = append(ips, parsed.To16())
	}
	sort.Slice(ips, func(i, j int) bool { return bytes.Compare(ips[i], ips[j]) < 0 })
	return exceptionSet{ips: ips}
}

// holdsAny reports whether any of these hosts is inside the target. The
// addresses of a network are a contiguous run in the sorted order, so the search
// looks only at that window.
func (e exceptionSet) holdsAny(states *portStatesView, target *net.IPNet) bool {
	if len(e.ips) == 0 {
		return false
	}
	network := target.IP.To16()
	if network == nil {
		return false
	}
	last := lastAddressOf(target)
	if last == nil {
		return false
	}
	// The first host at or after the network address.
	start := sort.Search(len(e.ips), func(i int) bool {
		states.exceptionChecks++
		return bytes.Compare(e.ips[i], network) >= 0
	})
	for i := start; i < len(e.ips); i++ {
		states.exceptionChecks++
		if bytes.Compare(e.ips[i], last) > 0 {
			return false
		}
		if target.Contains(e.ips[i]) {
			return true
		}
	}
	return false
}

// lastAddressOf returns the last address of a network, in the 16-byte form the
// exception set is sorted in. An IPv4 mask is widened to that form first.
func lastAddressOf(target *net.IPNet) net.IP {
	ip := target.IP.To16()
	if ip == nil {
		return nil
	}
	mask := target.Mask
	if len(mask) == net.IPv4len {
		wide := make(net.IPMask, net.IPv6len)
		for i := 0; i < 10; i++ {
			wide[i] = 0xff
		}
		wide[10], wide[11] = 0xff, 0xff
		copy(wide[12:], mask)
		mask = wide
	}
	if len(mask) != len(ip) {
		return nil
	}
	last := make(net.IP, len(ip))
	copy(last, ip)
	for i := range last {
		last[i] |= ^mask[i]
	}
	return last
}

// forEachPortState calls fn for every host the view reports, applying the same
// exclusions the scan used. Silent ranges are expanded here, so nothing holds
// one entry per address.
func (r *Runner) forEachPortState(states *portStatesView, fn func(ip string, s hostPortStates)) {
	if states == nil {
		return
	}
	report := func(ip string, s hostPortStates) {
		if r.isExcluded(ip) || !ipMatchesIpVersions(ip, r.options.IPVersion...) {
			return
		}
		fn(ip, s)
	}
	for ip, s := range states.known {
		report(ip, s)
	}
	// consumed records the overrides the ranges reported, so the loop below
	// reports the rest without searching the ranges again: a scan of many small
	// targets keeps one range per target, and searching them per override made
	// the enumeration quadratic.
	consumed := make(map[string]struct{}, len(states.overrides))
	for _, silent := range states.silent {
		stream, err := mapcidr.IPAddressesAsStream(silent.target.String())
		if err != nil {
			continue
		}
		for ip := range stream {
			if _, known := states.known[ip]; known {
				continue
			}
			if s, ok := states.overrides[ip]; ok {
				consumed[ip] = struct{}{}
				report(ip, s)
				continue
			}
			report(ip, hostPortStates{filtered: silent.filtered})
		}
	}
	// An override outside every range belongs to a target whose count depends on
	// the host, which keeps no range at all: without this its hosts would be
	// dropped from every output.
	for ip, s := range states.overrides {
		if _, done := consumed[ip]; done {
			continue
		}
		if _, known := states.known[ip]; known {
			continue
		}
		report(ip, s)
	}
}

// canReplayTarget reports whether the send phase could have probed this target,
// which is what makes replaying its unanswered hosts meaningful. The send loop
// counts a target's addresses in a signed 64-bit integer, so an IPv6 /64 counts
// as zero and an IPv6 /65 or wider overflows to a negative number: in both cases
// nothing is sent, and a replay would report ports that were never probed.
func canReplayTarget(target *net.IPNet) bool {
	return int64(mapcidr.AddressCountIpnet(target)) > 0
}

// sendPhaseCouldSize reports whether the send loop could size every port tier
// of this scan. It sizes a tier as the summed address count of every target
// times the tier's port count in a signed 64-bit integer, so when that sum or
// product overflows nothing is sent for any target, even one whose own count
// fits, and no target of the scan can be replayed.
func (r *Runner) sendPhaseCouldSize() bool {
	var total uint64
	for _, targets := range [][]*net.IPNet{r.scanTargets4, r.scanTargets6} {
		for _, target := range targets {
			if target == nil {
				continue
			}
			count := mapcidr.AddressCountIpnet(target)
			if total+count < total {
				return false
			}
			total += count
		}
	}
	if total > math.MaxInt64 {
		return false
	}
	for _, tier := range buildPortTiers(r.scanner.Ports, !r.options.NoPortPriority) {
		if n := uint64(len(tier)); n > 0 && total > math.MaxInt64/n {
			return false
		}
	}
	return true
}

// recordUnknownCoverage remembers a host with at least one probe that never left
// this machine. Without a derived filtered count nothing reads the record, so it
// is not kept.
func (r *Runner) recordUnknownCoverage(ip string) {
	if !r.countFiltered.Load() {
		return
	}
	r.unknownCoverage.Store(ip, struct{}{})
}

// hadUnknownProbes reports whether this host's ports were not all tested: a
// probe failed on this machine instead of reaching it, or --verify did not
// confirm the ports that answered.
func (r *Runner) hadUnknownProbes(ip string) bool {
	if _, failed := r.unknownCoverage.Load(ip); failed {
		return true
	}
	_, dropped := r.verifyDroppedHosts.Load(ip)
	return dropped
}

// resetPortStatesCache drops the memoized view so the next enumeration computes
// its own counts instead of reusing the previous scan's.
func (r *Runner) resetPortStatesCache() {
	r.portStatesMu.Lock()
	defer r.portStatesMu.Unlock()
	r.portStatesFor = nil
	r.portStatesCache = nil
}

// probedTCPPorts counts the tcp ports in the scan list, and those of them a
// CDN host is still probed on (see canIScanIfCDN).
func (r *Runner) probedTCPPorts() (all, web int) {
	for _, p := range r.scanner.Ports {
		if p.Protocol != protocol.TCP {
			continue
		}
		all++
		if p.Port == 80 || p.Port == 443 {
			web++
		}
	}
	return all, web
}

// outputPortStates logs closed and filtered counts per host and, in JSON and
// CSV modes, writes one closed record per port. Plain stdout stays open-only,
// so piping naabu into other tools is unchanged.
func (r *Runner) outputPortStates(states *portStatesView, file *os.File, stdoutHeader, fileHeader *bool) {
	if states == nil {
		return
	}
	ips := make([]string, 0, len(states.known))
	for ip := range states.known {
		if ipMatchesIpVersions(ip, r.options.IPVersion...) {
			ips = append(ips, ip)
		}
	}
	sort.Slice(ips, func(i, j int) bool { return compareIPStrings(ips[i], ips[j]) < 0 })

	// The hosts that produced a result come first, sorted. The silent ranges
	// follow in target order, expanded as they are written: holding every
	// address of an IPv4 /8 to sort it was the memory the range avoids.
	write := func(ip string, s hostPortStates) {
		hosts, _ := r.hostsForIP(ip)
		if len(hosts) == 0 {
			hosts = []string{ip}
		}
		for _, host := range hosts {
			if host == "ip" {
				host = ip
			}
			if s.filtered >= 0 {
				gologger.Info().Msgf("Found %d closed and %d filtered ports on host %s (%s)\n", len(s.closed), s.filtered, host, ip)
			} else {
				gologger.Info().Msgf("Found %d closed ports on host %s (%s)\n", len(s.closed), host, ip)
			}
			if (!r.options.JSON && !r.options.CSV) || len(s.closed) == 0 {
				continue
			}
			if !r.options.DisableStdout {
				gologger.Silent().Msgf("%s", r.closedRecords(host, ip, s.closed, stdoutHeader))
			}
			if file != nil {
				if _, err := file.WriteString(r.closedRecords(host, ip, s.closed, fileHeader)); err != nil {
					gologger.Error().Msgf("Could not write closed ports of %s to file: %s\n", ip, err)
				}
			}
		}
	}
	for _, ip := range ips {
		write(ip, states.known[ip])
	}
	r.forEachPortState(states, func(ip string, s hostPortStates) {
		if _, known := states.known[ip]; known {
			return
		}
		write(ip, s)
	})
}

func (r *Runner) closedRecords(host, ip string, closed []*port.Port, csvHeader *bool) string {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	for _, p := range closed {
		data := &Result{IP: ip, Port: p.Port, Protocol: p.Protocol.String(), State: stateClosed, TimeStamp: time.Now().UTC()}
		if host != ip {
			data.Host = host
		}
		if r.options.JSON {
			b, err := data.JSON(r.options.ExcludeOutputFields)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(&buffer, "%s\n", b)
			continue
		}
		if *csvHeader {
			_ = writeCSVHeaders(data, writer, r.options.ExcludeOutputFields)
			*csvHeader = false
		}
		_ = writeCSVRow(data, writer, r.options.ExcludeOutputFields)
	}
	writer.Flush()
	return buffer.String()
}
