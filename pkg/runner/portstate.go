package runner

import (
	"bytes"
	"encoding/csv"
	"fmt"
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
func (r *Runner) portStates(scanResults *result.Result) map[string]hostPortStates {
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

func (r *Runner) computePortStates(scanResults *result.Result) map[string]hostPortStates {
	states := make(map[string]hostPortStates)
	for ip, ports := range scanResults.GetClosedPorts() {
		states[ip] = hostPortStates{closed: sortedPorts(ports), filtered: -1}
	}
	// A scan that did not run to completion leaves targets unprobed; replaying
	// them would report ports that were never sent as filtered.
	if !r.countFiltered.Load() || !r.scanFinished.Load() {
		return states
	}
	openCounts := scanResults.GetTCPPortCounts()
	for ip := range openCounts {
		if _, ok := states[ip]; !ok {
			states[ip] = hostPortStates{filtered: -1}
		}
	}
	allTCP, webTCP := r.probedTCPPorts()
	r.addUnansweredHosts(states, scanResults, allTCP, webTCP)
	for ip, s := range states {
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
			states[ip] = s
		}
	}
	return states
}

// addUnansweredHosts records every probed host that produced no answer at all as
// fully filtered. A host that answers nothing never reaches the result, so
// without this its filtered ports were the one case -port-state stayed silent
// about: a firewall that drops every probe is exactly that host. It re-streams
// the targets instead of holding them in a separate list, so only the reported
// host states are kept.
func (r *Runner) addUnansweredHosts(states map[string]hostPortStates, scanResults *result.Result, allTCP, webTCP int) {
	for _, targets := range [][]*net.IPNet{r.scanTargets4, r.scanTargets6} {
		for _, target := range targets {
			// The send phase sizes a target by its address count in a signed
			// 64-bit integer, so a range of 2^63 addresses or more overflows it
			// and nothing is probed. Replaying such a target would report every
			// address in it as filtered although no probe was sent.
			if target == nil || !canReplayTarget(target) {
				continue
			}
			stream, err := mapcidr.IPAddressesAsStream(target.String())
			if err != nil {
				continue
			}
			for ip := range stream {
				if _, seen := states[ip]; seen {
					continue
				}
				if r.isExcluded(ip) || !ipMatchesIpVersions(ip, r.options.IPVersion...) {
					continue
				}
				probed := allTCP
				// Port 0 passes only for hosts the CDN rule leaves unrestricted.
				if !r.canIScanIfCDN(ip, &port.Port{}) {
					probed = webTCP
				}
				if probed == 0 {
					continue
				}
				// -port-threshold stops probing a host early. --verify can then
				// drop the open port that would have seeded it here, and its
				// remaining ports were never probed: leave the count unknown
				// rather than calling every one of them filtered.
				if scanResults.HasSkipped(ip) {
					states[ip] = hostPortStates{filtered: -1}
					continue
				}
				// A probe that failed on this machine never reached the target,
				// so this host was not tested either.
				if r.hadUnknownProbes(ip) {
					states[ip] = hostPortStates{filtered: -1}
					continue
				}
				states[ip] = hostPortStates{filtered: probed}
			}
		}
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
func (r *Runner) outputPortStates(states map[string]hostPortStates, file *os.File, stdoutHeader, fileHeader *bool) {
	ips := make([]string, 0, len(states))
	for ip := range states {
		if ipMatchesIpVersions(ip, r.options.IPVersion...) {
			ips = append(ips, ip)
		}
	}
	sort.Slice(ips, func(i, j int) bool { return compareIPStrings(ips[i], ips[j]) < 0 })

	for _, ip := range ips {
		s := states[ip]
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
