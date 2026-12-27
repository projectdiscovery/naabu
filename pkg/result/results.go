package result

import (
	"context"
	"fmt"
	"math/bits"
	"net"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result/confidence"
)

type ResultFn func(*HostResult)

type OSFingerprint struct {
	Target     string
	DeviceType string
	Running    string
	OSCPE      string
	OSDetails  string
}

type HostResult struct {
	Host       string
	IP         string
	Ports      []*port.Port
	Confidence confidence.ConfidenceLevel
	OS         *OSFingerprint
	MacAddress string
	MacVendor  string
	IsDeadHost bool
}

// Result of the scan
type Result struct {
	sync.RWMutex
	ipPorts   map[string]map[string]*port.Port
	closed    map[string]*closedSet
	ips       map[string]struct{}
	skipped   map[string]struct{}
	deadHosts map[string]struct{}
	macs      map[string]string
	os        map[string]OSFingerprint
}

// NewResult structure
func NewResult() *Result {
	return &Result{
		ipPorts:   make(map[string]map[string]*port.Port),
		closed:    make(map[string]*closedSet),
		ips:       make(map[string]struct{}),
		skipped:   make(map[string]struct{}),
		deadHosts: make(map[string]struct{}),
		macs:      make(map[string]string),
		os:        make(map[string]OSFingerprint),
	}
}

// GetIPs returns a snapshot of the ips. The lock is released before returning,
// so the caller may use any other Result method while ranging over it.
func (r *Result) GetIPs() chan string {
	r.RLock()
	defer r.RUnlock()

	out := make(chan string, len(r.ips))
	for ip := range r.ips {
		out <- ip
	}
	close(out)

	return out
}

func (r *Result) HasIPS() bool {
	r.RLock()
	defer r.RUnlock()

	return len(r.ips) > 0
}

// GetIPsPorts returns a snapshot of the ips and ports. The lock is released
// before streaming, so the caller may use any other Result method while
// ranging over it. The ports and OS info are copies: changes to stored results
// go through Result methods such as UpdatePortService.
func (r *Result) GetIPsPorts() chan *HostResult {
	r.RLock()
	hostResults := make([]*HostResult, 0, len(r.ipPorts))
	for ip, ports := range r.ipPorts {
		confidenceLevel := confidence.Normal
		if _, ok := r.skipped[ip]; ok {
			confidenceLevel = confidence.Low
		}
		hostPorts := make([]*port.Port, 0, len(ports))
		for _, p := range ports {
			hostPorts = append(hostPorts, copyPort(p))
		}
		hostResult := &HostResult{IP: ip, Ports: hostPorts, Confidence: confidenceLevel}
		if osfp, ok := r.os[ip]; ok {
			hostResult.OS = &osfp
		}
		hostResults = append(hostResults, hostResult)
	}
	r.RUnlock()

	// buffered so the producer never blocks if the caller stops ranging early
	out := make(chan *HostResult, len(hostResults))

	go func() {
		defer close(out)

		for _, hostResult := range hostResults {
			// Perform ARP lookup for private/local network IPs
			if isPrivateIP(hostResult.IP) {
				if macAddr, err := GetMacAddress(hostResult.IP); err == nil {
					hostResult.MacAddress = macAddr
				}
			}

			out <- hostResult
		}
	}()

	return out
}

// copyPort returns a copy of p that shares no memory with it, service info
// included, so changes made through a snapshot never reach the stored port.
func copyPort(p *port.Port) *port.Port {
	cp := *p
	cp.Service = copyService(p.Service)
	return &cp
}

// copyService returns a copy of s that shares no memory with it.
func copyService(s *port.Service) *port.Service {
	if s == nil {
		return nil
	}
	cs := *s
	cs.CPEs = slices.Clone(s.CPEs)
	return &cs
}

func (r *Result) HasIPsPorts() bool {
	r.RLock()
	defer r.RUnlock()

	return len(r.ipPorts) > 0
}

// AddPort to a specific ip
func (r *Result) AddPort(ip string, p *port.Port) {
	r.Lock()
	defer r.Unlock()

	if _, ok := r.ipPorts[ip]; !ok {
		r.ipPorts[ip] = make(map[string]*port.Port)
	}

	r.ipPorts[ip][portIdentity(p)] = p
	r.ips[ip] = struct{}{}
	if set := r.closed[ip]; set != nil {
		set.remove(p)
	}
}

// closedSet holds the closed tcp ports of one host as a bitset. A scan of the
// whole port range finds tens of thousands of closed ports per host, which a
// map of port pointers would store at about 100 bytes each; the bitset is a
// fixed 8 KiB per host.
type closedSet struct {
	bits  [1 << 10]uint64
	count int
}

func closedIndex(p *port.Port) (word int, mask uint64, ok bool) {
	if p == nil || p.Protocol != protocol.TCP || p.Port < 0 || p.Port > 65535 {
		return 0, 0, false
	}
	return p.Port >> 6, 1 << (uint(p.Port) & 63), true
}

func (c *closedSet) add(p *port.Port) {
	if word, mask, ok := closedIndex(p); ok && c.bits[word]&mask == 0 {
		c.bits[word] |= mask
		c.count++
	}
}

func (c *closedSet) remove(p *port.Port) {
	if word, mask, ok := closedIndex(p); ok && c.bits[word]&mask != 0 {
		c.bits[word] &^= mask
		c.count--
	}
}

func (c *closedSet) ports() []*port.Port {
	out := make([]*port.Port, 0, c.count)
	for word, w := range &c.bits {
		for ; w != 0; w &= w - 1 {
			out = append(out, &port.Port{Port: word<<6 + bits.TrailingZeros64(w), Protocol: protocol.TCP})
		}
	}
	return out
}

// AddClosedPort records that ip answered the tcp port p with a reset. An open
// reply wins over a reset whichever arrives first, so AddPort also clears the
// port here. Ports that are not tcp are ignored.
func (r *Result) AddClosedPort(ip string, p *port.Port) {
	if p == nil {
		return
	}
	r.Lock()
	defer r.Unlock()

	if _, open := r.ipPorts[ip][portIdentity(p)]; open {
		return
	}
	set, ok := r.closed[ip]
	if !ok {
		set = &closedSet{}
		r.closed[ip] = set
	}
	set.add(p)
}

// GetClosedPorts returns the closed ports recorded per ip, in port order.
func (r *Result) GetClosedPorts() map[string][]*port.Port {
	r.RLock()
	defer r.RUnlock()

	out := make(map[string][]*port.Port, len(r.closed))
	for ip, set := range r.closed {
		if set.count == 0 {
			continue
		}
		out[ip] = set.ports()
	}
	return out
}

// MergeClosedPorts copies the closed ports of other into r, skipping any port
// r holds open.
func (r *Result) MergeClosedPorts(other *Result) {
	for ip, ports := range other.GetClosedPorts() {
		for _, p := range ports {
			r.AddClosedPort(ip, p)
		}
	}
}

// SetPorts for a specific ip
func (r *Result) SetPorts(ip string, ports []*port.Port) {
	r.Lock()
	defer r.Unlock()

	if _, ok := r.ipPorts[ip]; !ok {
		r.ipPorts[ip] = make(map[string]*port.Port)
	}

	for _, p := range ports {
		r.ipPorts[ip][portIdentity(p)] = p
		if set := r.closed[ip]; set != nil {
			set.remove(p)
		}
	}
	r.ips[ip] = struct{}{}
}

// portIdentity is the result-map key. Port.String() prints the number alone,
// so using it made tcp/80 and udp/80 the same entry: recording one skipped
// the scan of the other, and the output could keep only one of them.
func portIdentity(p *port.Port) string {
	return fmt.Sprintf("%d/%s", p.Port, p.Protocol)
}

// UpdatePortService copies the service info of p onto the stored port of ip
// with the same number and protocol. It reports whether ip already has that
// port, so callers can add p when it doesn't.
func (r *Result) UpdatePortService(ip string, p *port.Port) bool {
	r.Lock()
	defer r.Unlock()

	existing, ok := r.ipPorts[ip][portIdentity(p)]
	if !ok {
		return false
	}
	if p.Service != nil {
		existing.Service = copyService(p.Service)
	}
	return true
}

// IPHasPort checks if an ip has a specific port
func (r *Result) IPHasPort(ip string, p *port.Port) bool {
	r.RLock()
	defer r.RUnlock()

	ipPorts, hasports := r.ipPorts[ip]
	if !hasports {
		return false
	}
	_, hasport := ipPorts[portIdentity(p)]

	return hasport
}

// AddIp adds an ip to the results
func (r *Result) AddIp(ip string) {
	r.Lock()
	defer r.Unlock()

	r.ips[ip] = struct{}{}
}

// AddDeadHost records an ip that was probed during host discovery but did
// not respond. Storage is a set, so repeated calls for the same ip are
// idempotent and never inflate counts.
func (r *Result) AddDeadHost(ip string) {
	r.Lock()
	defer r.Unlock()

	r.deadHosts[ip] = struct{}{}
}

// HasDeadHosts reports whether any dead host has been recorded.
func (r *Result) HasDeadHosts() bool {
	r.RLock()
	defer r.RUnlock()

	return len(r.deadHosts) > 0
}

// GetDeadHosts returns the list of recorded dead hosts.
func (r *Result) GetDeadHosts() []string {
	r.RLock()
	defer r.RUnlock()

	dead := make([]string, 0, len(r.deadHosts))
	for ip := range r.deadHosts {
		dead = append(dead, ip)
	}
	return dead
}

// SetMACAddress associates a hardware address with an ip discovered during
// host discovery (e.g. captured from an ARP reply).
func (r *Result) SetMACAddress(ip, mac string) {
	if mac == "" {
		return
	}
	r.Lock()
	defer r.Unlock()

	r.macs[ip] = mac
}

// GetMACAddress returns the hardware address recorded for an ip, if any.
func (r *Result) GetMACAddress(ip string) string {
	r.RLock()
	defer r.RUnlock()

	return r.macs[ip]
}

// HasIP checks if an ip has been seen
func (r *Result) HasIP(ip string) bool {
	r.RLock()
	defer r.RUnlock()

	_, ok := r.ips[ip]
	return ok
}

func (r *Result) IsEmpty() bool {
	return r.Len() == 0
}

func (r *Result) Len() int {
	r.RLock()
	defer r.RUnlock()

	return len(r.ips)
}

// GetOpenPortNumbers returns the deduplicated set of port numbers that
// have been found open across all hosts. It acquires a single RLock
// and releases it before returning. Safe to call while writers
// (ex. AddPort from TCPResultWorker) are active.
func (r *Result) GetOpenPortNumbers() []int {
	r.RLock()
	defer r.RUnlock()

	seen := make(map[int]struct{})
	for _, ports := range r.ipPorts {
		for _, p := range ports {
			seen[p.Port] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	return out
}

// GetHostCountForPort returns the number of unique hosts that have a
// specific port open. Uses a single RLock, safe during concurrent writes.
func (r *Result) GetHostCountForPort(portNum int) int {
	r.RLock()
	defer r.RUnlock()

	// The result map is keyed by "number/protocol" (see portIdentity), so a
	// bare number cannot be used as a lookup key; match on the port number.
	count := 0
	for _, ports := range r.ipPorts {
		for _, p := range ports {
			if p.Port == portNum {
				count++
				break
			}
		}
	}
	return count
}

// GetHostPortsMap returns a snapshot of all discovered host->port mappings
// suitable for training prediction models. Only hosts with at least 2 ports
// are included (single-port hosts don't provide correlation signal).
func (r *Result) GetHostPortsMap() map[string][]int {
	r.RLock()
	defer r.RUnlock()

	out := make(map[string][]int, len(r.ipPorts))
	for ip, ports := range r.ipPorts {
		if len(ports) < 2 {
			continue
		}
		// ipPorts is keyed by number and protocol (see portIdentity), so a
		// port open over both tcp and udp is two entries for one number.
		// Collect distinct numbers so such a host is not taken for a
		// multi-port host and the list does not repeat a number.
		seen := make(map[int]struct{}, len(ports))
		portList := make([]int, 0, len(ports))
		for _, p := range ports {
			if _, ok := seen[p.Port]; ok {
				continue
			}
			seen[p.Port] = struct{}{}
			portList = append(portList, p.Port)
		}
		if len(portList) < 2 {
			continue
		}
		out[ip] = portList
	}
	return out
}

// GetTCPPortCounts returns how many open tcp ports each ip has.
func (r *Result) GetTCPPortCounts() map[string]int {
	r.RLock()
	defer r.RUnlock()

	out := make(map[string]int, len(r.ipPorts))
	for ip, ports := range r.ipPorts {
		for _, p := range ports {
			if p.Protocol == protocol.TCP {
				out[ip]++
			}
		}
	}
	return out
}

// GetPortCount returns the number of ports discovered for an ip
func (r *Result) GetPortCount(host string) int {
	r.RLock()
	defer r.RUnlock()

	return len(r.ipPorts[host])
}

// AddSkipped adds an ip to the skipped list
func (r *Result) AddSkipped(ip string) {
	r.Lock()
	defer r.Unlock()

	r.skipped[ip] = struct{}{}
}

// SkippedIPs returns the ips that were skipped, so a caller can tell which
// targets hold one without walking every address of every target.
func (r *Result) SkippedIPs() []string {
	r.RLock()
	defer r.RUnlock()
	ips := make([]string, 0, len(r.skipped))
	for ip := range r.skipped {
		ips = append(ips, ip)
	}
	return ips
}

// HasAnySkipped reports whether any ip was skipped, which lets a caller avoid
// walking a whole range when no host in it can differ.
func (r *Result) HasAnySkipped() bool {
	r.RLock()
	defer r.RUnlock()
	return len(r.skipped) > 0
}

// HasSkipped checks if an ip has been skipped
func (r *Result) HasSkipped(ip string) bool {
	r.RLock()
	defer r.RUnlock()

	_, ok := r.skipped[ip]
	return ok
}

// UpdateHostOS stores a copy of the OS info for a given IP. A nil fingerprint
// is ignored so it never clears previously recorded info.
func (r *Result) UpdateHostOS(ip string, osfp *OSFingerprint) {
	if osfp == nil {
		return
	}
	r.Lock()
	defer r.Unlock()

	r.os[ip] = *osfp
}

// isPrivateIP checks if an IP address is in a private/local network range
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsPrivate()
}

// GetMacAddress retrieves the MAC address for a given target (IP address or hostname).
// It resolves hostnames to IP addresses first, then queries the ARP table.
// Returns an empty string if the MAC address cannot be found.
func GetMacAddress(target string) (string, error) {
	// Resolve hostname to IP if needed
	ip := target
	if net.ParseIP(target) == nil {
		// Not a valid IP, try to resolve as hostname
		ips, err := net.LookupIP(target)
		if err != nil || len(ips) == 0 {
			return "", fmt.Errorf("failed to resolve hostname %s: %w", target, err)
		}
		// Use the first IPv4 address if available, otherwise use the first address
		for _, addr := range ips {
			if addr.To4() != nil {
				ip = addr.String()
				break
			}
		}
		if ip == target {
			ip = ips[0].String()
		}
	}

	// Determine ARP command arguments based on OS
	var arpArgs []string
	switch runtime.GOOS {
	case "linux", "darwin":
		// Linux and macOS use the same command format
		arpArgs = []string{"-n", ip}
	case "windows":
		// Windows uses different arguments
		arpArgs = []string{"-a", ip}
	default:
		return "", fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
	}

	// Query ARP table
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "arp", arpArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to execute arp command: %w", err)
	}

	// Parse ARP output to find MAC address
	outputStr := string(output)

	// Windows output is line-based, so check each line for the IP
	if runtime.GOOS == "windows" {
		lines := strings.Split(outputStr, "\n")
		for _, line := range lines {
			if strings.Contains(line, ip) {
				for _, field := range strings.FieldsFunc(line, unicode.IsSpace) {
					if mac, err := net.ParseMAC(field); err == nil {
						return mac.String(), nil
					}
				}
			}
		}
	} else {
		// Linux and macOS: parse all fields in the output
		for _, field := range strings.FieldsFunc(outputStr, unicode.IsSpace) {
			if mac, err := net.ParseMAC(field); err == nil {
				return mac.String(), nil
			}
		}
	}

	return "", fmt.Errorf("MAC address not found in ARP table for %s", ip)
}
