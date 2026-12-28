package runner

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	iputil "github.com/projectdiscovery/utils/ip"
)

// nmapHostData is the flattened per-host view used to render the nmap-compatible
// XML and greppable outputs.
type nmapHostData struct {
	ip       string
	hostname string
	mac      string
	macVnd   string
	ports    []*port.Port
	// closed and filtered come from -port-state.
	closed   []*port.Port
	filtered int
}

// --- XML schema (subset of nmap's DTD, enough for common consumers) ---

type xmlRun struct {
	XMLName          xml.Name    `xml:"nmaprun"`
	Scanner          string      `xml:"scanner,attr"`
	Args             string      `xml:"args,attr,omitempty"`
	Start            int64       `xml:"start,attr"`
	StartStr         string      `xml:"startstr,attr"`
	Version          string      `xml:"version,attr"`
	XMLOutputVersion string      `xml:"xmloutputversion,attr"`
	ScanInfo         xmlScanInfo `xml:"scaninfo"`
	Hosts            []xmlHost   `xml:"host"`
	RunStats         xmlRunStats `xml:"runstats"`
}

type xmlScanInfo struct {
	Type     string `xml:"type,attr"`
	Protocol string `xml:"protocol,attr"`
}

type xmlHost struct {
	Status    xmlStatus     `xml:"status"`
	Addresses []xmlAddress  `xml:"address"`
	Hostnames *xmlHostnames `xml:"hostnames,omitempty"`
	Ports     *xmlPorts     `xml:"ports,omitempty"`
}

type xmlStatus struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr,omitempty"`
}

type xmlAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
	Vendor   string `xml:"vendor,attr,omitempty"`
}

type xmlHostnames struct {
	Hostnames []xmlHostname `xml:"hostname"`
}

type xmlHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xmlPorts struct {
	Extra []xmlExtraPorts `xml:"extraports,omitempty"`
	Ports []xmlPort       `xml:"port"`
}

type xmlExtraPorts struct {
	State   string           `xml:"state,attr"`
	Count   int              `xml:"count,attr"`
	Reasons []xmlExtraReason `xml:"extrareasons"`
}

type xmlExtraReason struct {
	Reason string `xml:"reason,attr"`
	Count  int    `xml:"count,attr"`
}

type xmlPort struct {
	Protocol string       `xml:"protocol,attr"`
	PortID   int          `xml:"portid,attr"`
	State    xmlPortState `xml:"state"`
	Service  *xmlService  `xml:"service,omitempty"`
}

type xmlPortState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr,omitempty"`
}

type xmlService struct {
	Name      string   `xml:"name,attr,omitempty"`
	Product   string   `xml:"product,attr,omitempty"`
	Version   string   `xml:"version,attr,omitempty"`
	ExtraInfo string   `xml:"extrainfo,attr,omitempty"`
	Method    string   `xml:"method,attr,omitempty"`
	Conf      int      `xml:"conf,attr,omitempty"`
	CPEs      []string `xml:"cpe,omitempty"`
}

type xmlRunStats struct {
	Finished xmlFinished  `xml:"finished"`
	Hosts    xmlHostsStat `xml:"hosts"`
}

type xmlFinished struct {
	Time    int64  `xml:"time,attr"`
	TimeStr string `xml:"timestr,attr"`
	Elapsed string `xml:"elapsed,attr"`
	Exit    string `xml:"exit,attr"`
}

type xmlHostsStat struct {
	Up    int `xml:"up,attr"`
	Down  int `xml:"down,attr"`
	Total int `xml:"total,attr"`
}

const nmapTimeLayout = "Mon Jan 2 15:04:05 2006"

func addrType(ip string) string {
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
		return "ipv6"
	}
	return "ipv4"
}

// scanInfoType maps naabu scan types to nmap scaninfo "type" values.
func scanInfoType(scanType string) string {
	if scanType == SynScan {
		return "syn"
	}
	return "connect"
}

func newXMLService(svc *port.Service) *xmlService {
	if svc == nil || svc.Name == "" {
		return nil
	}
	return &xmlService{
		Name:      svc.Name,
		Product:   svc.Product,
		Version:   svc.Version,
		ExtraInfo: svc.ExtraInfo,
		Method:    svc.Method,
		Conf:      svc.Confidence,
		CPEs:      svc.CPEs,
	}
}

func newXMLExtraPorts(state, reason string, count int) xmlExtraPorts {
	return xmlExtraPorts{State: state, Count: count, Reasons: []xmlExtraReason{{Reason: reason, Count: count}}}
}

// scanInfoProtocol reports the protocol of the ports in the output. A scan
// whose emitted ports are all UDP reports udp; everything else keeps tcp.
func scanInfoProtocol(hosts []nmapHostData) string {
	sawPort := false
	for _, h := range hosts {
		for _, p := range h.ports {
			sawPort = true
			if p.Protocol != protocol.UDP {
				return "tcp"
			}
		}
		for _, p := range h.closed {
			sawPort = true
			if p.Protocol != protocol.UDP {
				return "tcp"
			}
		}
	}
	if sawPort {
		return "udp"
	}
	return "tcp"
}

// writeNmapXML renders hosts as an nmap-compatible XML document.
func writeNmapXML(w io.Writer, hosts []nmapHostData, scanType string, start, end time.Time) error {
	run := xmlRun{
		Scanner:          "naabu",
		Start:            start.Unix(),
		StartStr:         start.Format(nmapTimeLayout),
		Version:          Version,
		XMLOutputVersion: "1.05",
		ScanInfo:         xmlScanInfo{Type: scanInfoType(scanType), Protocol: scanInfoProtocol(hosts)},
	}

	for _, h := range hosts {
		// A host with open ports genuinely produced a syn-ack; a host from
		// discovery-only (no ports) has no probe-based reason, so report it the way
		// nmap marks assumed-up hosts rather than fabricating syn-ack.
		hostReason := "user-set"
		if len(h.ports) > 0 {
			// Like the per-port reason below, a host whose only open ports are
			// UDP was confirmed by a udp-response, not a syn-ack.
			hostReason = "udp-response"
			for _, p := range h.ports {
				if p.Protocol != protocol.UDP {
					hostReason = "syn-ack"
					break
				}
			}
		} else if len(h.closed) > 0 {
			hostReason = reasonReset
		} else if h.filtered > 0 {
			// A host that was probed and never answered is not "assumed up by the
			// user": every probe went unanswered, which is what the filtered count
			// on its ports already says.
			hostReason = reasonNoReply
		}
		xh := xmlHost{
			Status:    xmlStatus{State: "up", Reason: hostReason},
			Addresses: []xmlAddress{{Addr: h.ip, AddrType: addrType(h.ip)}},
		}
		if h.mac != "" {
			xh.Addresses = append(xh.Addresses, xmlAddress{Addr: h.mac, AddrType: "mac", Vendor: h.macVnd})
		}
		if h.hostname != "" && h.hostname != h.ip {
			xh.Hostnames = &xmlHostnames{Hostnames: []xmlHostname{{Name: h.hostname, Type: "user"}}}
		}
		if len(h.ports) > 0 || len(h.closed) > 0 || h.filtered > 0 {
			xp := &xmlPorts{}
			if h.filtered > 0 {
				xp.Extra = append(xp.Extra, newXMLExtraPorts(stateFiltered, reasonNoReply, h.filtered))
			}
			if len(h.closed) > collapseThreshold {
				xp.Extra = append(xp.Extra, newXMLExtraPorts(stateClosed, reasonReset, len(h.closed)))
			}
			for _, p := range h.ports {
				// nmap reports the probe that elicited the reply; a UDP open port
				// is confirmed by a udp-response, not a syn-ack.
				reason := "syn-ack"
				if p.Protocol == protocol.UDP {
					reason = "udp-response"
				}
				xp.Ports = append(xp.Ports, xmlPort{
					Protocol: p.Protocol.String(),
					PortID:   p.Port,
					State:    xmlPortState{State: stateOpen, Reason: reason},
					Service:  newXMLService(p.Service),
				})
			}
			if len(h.closed) <= collapseThreshold {
				for _, p := range h.closed {
					xp.Ports = append(xp.Ports, xmlPort{
						Protocol: p.Protocol.String(),
						PortID:   p.Port,
						State:    xmlPortState{State: stateClosed, Reason: reasonReset},
					})
				}
				sort.SliceStable(xp.Ports, func(i, j int) bool { return xp.Ports[i].PortID < xp.Ports[j].PortID })
			}
			xh.Ports = xp
		}
		run.Hosts = append(run.Hosts, xh)
	}

	run.RunStats = xmlRunStats{
		Finished: xmlFinished{
			Time:    end.Unix(),
			TimeStr: end.Format(nmapTimeLayout),
			Elapsed: fmt.Sprintf("%.2f", end.Sub(start).Seconds()),
			Exit:    "success",
		},
		Hosts: xmlHostsStat{Up: len(hosts), Down: 0, Total: len(hosts)},
	}

	if _, err := io.WriteString(w, xml.Header+"<!DOCTYPE nmaprun>\n"); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(run); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// grepSanitize strips the field separators greppable output relies on.
func grepSanitize(s string) string {
	return strings.NewReplacer("/", "|", ",", ";", "\n", " ", "\t", " ").Replace(s)
}

// writeGreppable renders hosts in nmap's greppable (-oG) format.
func writeGreppable(w io.Writer, hosts []nmapHostData, start, end time.Time) error {
	if _, err := fmt.Fprintf(w, "# Naabu %s scan initiated %s\n", Version, start.Format(nmapTimeLayout)); err != nil {
		return err
	}
	for _, h := range hosts {
		// Sanitize the hostname: greppable output is line-oriented, and a PTR record
		// carrying an embedded newline/tab would otherwise inject spurious lines.
		name := grepSanitize(h.hostname)
		if name == "" {
			name = h.ip
		}
		if len(h.ports) == 0 && len(h.closed) == 0 && h.filtered <= 0 {
			if _, err := fmt.Fprintf(w, "Host: %s (%s)\tStatus: Up\n", h.ip, name); err != nil {
				return err
			}
			continue
		}
		type entry struct {
			port int
			text string
		}
		var entries []entry
		for _, p := range h.ports {
			svcName := ""
			version := ""
			if p.Service != nil {
				svcName = grepSanitize(p.Service.Name)
				version = grepSanitize(strings.TrimSpace(p.Service.Product + " " + p.Service.Version))
			}
			// portid/state/protocol/owner/service/rpc/version
			entries = append(entries, entry{p.Port, fmt.Sprintf("%d/open/%s//%s//%s/", p.Port, p.Protocol.String(), svcName, version)})
		}
		ignoredState, ignored := stateFiltered, h.filtered
		// Greppable output has room for one ignored state. Filtered takes it
		// whenever there is any, since it can only be a count; closed ports
		// are then listed.
		if h.filtered == 0 && len(h.closed) > collapseThreshold {
			ignoredState, ignored = stateClosed, len(h.closed)
		} else {
			for _, p := range h.closed {
				entries = append(entries, entry{p.Port, fmt.Sprintf("%d/closed/%s/////", p.Port, p.Protocol.String())})
			}
		}
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].port < entries[j].port })
		parts := make([]string, 0, len(entries))
		for _, e := range entries {
			parts = append(parts, e.text)
		}
		line := fmt.Sprintf("Host: %s (%s)\tPorts: %s", h.ip, name, strings.Join(parts, ", "))
		if ignored > 0 {
			line += fmt.Sprintf("\tIgnored State: %s (%d)", ignoredState, ignored)
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	upHosts := len(hosts)
	if _, err := fmt.Fprintf(w, "# Naabu done at %s -- %d IP addresses (%d hosts up) scanned\n",
		end.Format(nmapTimeLayout), upHosts, upHosts); err != nil {
		return err
	}
	return nil
}

// collectNmapHosts flattens the scan result set into the per-host view used by
// the nmap-compatible writers, resolving hostnames the same way handleOutput does.
func (r *Runner) collectNmapHosts(scanResults *result.Result) []nmapHostData {
	var hosts []nmapHostData
	switch {
	case scanResults.HasIPsPorts():
		for hostResult := range scanResults.GetIPsPorts() {
			if !ipMatchesIpVersions(hostResult.IP, r.options.IPVersion...) {
				continue
			}
			hosts = append(hosts, nmapHostData{
				ip:       hostResult.IP,
				hostname: r.primaryHostname(hostResult.IP),
				mac:      hostResult.MacAddress,
				macVnd:   vendorFromMAC(hostResult.MacAddress),
				ports:    sortedPorts(hostResult.Ports),
			})
		}
	case scanResults.HasIPS():
		for hostIP := range scanResults.GetIPs() {
			if !ipMatchesIpVersions(hostIP, r.options.IPVersion...) {
				continue
			}
			hosts = append(hosts, nmapHostData{
				ip:       hostIP,
				hostname: r.primaryHostname(hostIP),
			})
		}
	}
	hosts = r.addPortStates(hosts, r.portStates(scanResults))
	// The result store is map-backed, so host and port order is otherwise random
	// per run; sort for reproducible output (and to match nmap's ordering).
	sort.Slice(hosts, func(i, j int) bool {
		return compareIPStrings(hosts[i].ip, hosts[j].ip) < 0
	})
	return hosts
}

// addPortStates merges -port-state results into hosts, adding the hosts that
// answered only with resets.
func (r *Runner) addPortStates(hosts []nmapHostData, states map[string]hostPortStates) []nmapHostData {
	index := make(map[string]int, len(hosts))
	for i, h := range hosts {
		index[h.ip] = i
	}
	for ip, s := range states {
		if !ipMatchesIpVersions(ip, r.options.IPVersion...) {
			continue
		}
		i, ok := index[ip]
		if !ok {
			hosts = append(hosts, nmapHostData{ip: ip, hostname: r.primaryHostname(ip)})
			i = len(hosts) - 1
		}
		hosts[i].closed = s.closed
		hosts[i].filtered = max(s.filtered, 0)
	}
	return hosts
}

// sortedPorts returns a copy of ports ordered by (port, protocol) so the output
// is deterministic without mutating the shared result store.
func sortedPorts(ports []*port.Port) []*port.Port {
	if len(ports) == 0 {
		return ports
	}
	out := make([]*port.Port, len(ports))
	copy(out, ports)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Protocol.String() < out[j].Protocol.String()
	})
	return out
}

// compareIPStrings orders two IP strings numerically (by parsed bytes) so 9 < 10
// and IPv4 sorts before IPv6; unparseable values fall back to lexical order.
func compareIPStrings(a, b string) int {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return strings.Compare(a, b)
	}
	return bytes.Compare(ia.To16(), ib.To16())
}

// primaryHostname returns the first non-IP hostname recorded for an IP, or "".
func (r *Runner) primaryHostname(ip string) string {
	dt, err := r.hostsForIP(ip)
	if err != nil {
		return ""
	}
	for _, h := range dt {
		if h != "" && h != "ip" && !iputil.IsIP(h) {
			return h
		}
	}
	return ""
}

// writeNmapFormats emits the nmap-compatible XML and greppable outputs when the
// corresponding -oX / -oG flags are set.
func (r *Runner) writeNmapFormats(scanResults *result.Result) {
	if r.options.XMLOutput == "" && r.options.GrepOutput == "" {
		return
	}
	if r.scanStartTime.IsZero() {
		r.scanStartTime = time.Now()
	}
	hosts := r.collectNmapHosts(scanResults)

	if r.options.XMLOutput != "" {
		r.emitNmapFile(r.options.XMLOutput, func(w io.Writer) error {
			return writeNmapXML(w, hosts, r.options.ScanType, r.scanStartTime, time.Now())
		})
	}
	if r.options.GrepOutput != "" {
		r.emitNmapFile(r.options.GrepOutput, func(w io.Writer) error {
			return writeGreppable(w, hosts, r.scanStartTime, time.Now())
		})
	}
}

func (r *Runner) emitNmapFile(path string, write func(io.Writer) error) {
	if path == "-" {
		if err := write(os.Stdout); err != nil {
			gologger.Error().Msgf("could not write nmap output: %s\n", err)
		}
		return
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			gologger.Error().Msgf("could not create output dir %s: %s\n", dir, err)
			r.recordOutputError(fmt.Errorf("could not create output folder %s: %w", dir, err))
			return
		}
	}
	f, err := os.Create(path)
	if err != nil {
		gologger.Error().Msgf("could not create output file %s: %s\n", path, err)
		r.recordOutputError(fmt.Errorf("could not create output file %s: %w", path, err))
		return
	}
	defer func() { _ = f.Close() }()
	if err := write(f); err != nil {
		gologger.Error().Msgf("could not write output file %s: %s\n", path, err)
		r.recordOutputError(fmt.Errorf("could not write output file %s: %w", path, err))
	}
}
