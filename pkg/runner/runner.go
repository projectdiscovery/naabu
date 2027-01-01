package runner

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/blackrock"
	"github.com/projectdiscovery/clistats"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/gcache"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/naabu/v2/pkg/fingerprint"
	"github.com/projectdiscovery/naabu/v2/pkg/macvendor"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/result/confidence"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/projectdiscovery/naabu/v2/pkg/utils/limits"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/uncover/sources/agent/shodanidb"
	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
	sliceutil "github.com/projectdiscovery/utils/slice"
	"github.com/remeh/sizedwaitgroup"
	"golang.org/x/net/proxy"
)

// defaultUniqueCacheSize bounds the output de-duplication LRU. ~64K entries
// keeps memory flat (a few MB) while comfortably covering retry/retransmit
// duplicate windows on large scans.
const defaultUniqueCacheSize = 65536

// Runner is an instance of the port enumeration
// client used to orchestrate the whole process.
type Runner struct {
	options        *Options
	targetsFile    string
	scanner        *scan.Scanner
	limiter        *ratelimit.Limiter
	wgscan         sizedwaitgroup.SizedWaitGroup
	dnsclient      *dnsx.DNSX
	dnsclientProxy *dnsx.DNSX
	stats          *clistats.Statistics
	streamChannel  chan Target
	excludedIpsNP  *networkpolicy.NetworkPolicy
	// excludedTCPPorts holds the TCP ports from -ep, checked for the port of
	// each host:port target. See isPortExcluded.
	excludedTCPPorts map[int]struct{}
	// countFiltered is set when -port-state can derive filtered ports; see
	// enableFilteredCount. It is atomic because the raw SYN drop hook reads it
	// from the transport worker while RunEnumeration sets it.
	countFiltered atomic.Bool
	// scanTargets4/scanTargets6 are the probed targets of the current scan, used
	// by -port-state to report hosts that never answered. See enableFilteredCount.
	scanTargets4, scanTargets6 []*net.IPNet
	// scanFinished is set when the send phase reached its end with the budget
	// intact, so every target was probed. It stays clear for an interrupted scan,
	// one cut short by -max-runtime, and one that resumed past a checkpoint; in
	// those cases -port-state reports no derived filtered counts, because a
	// target that was never probed is not a target that stayed silent. See
	// computePortStates.
	scanFinished atomic.Bool
	// unknownCoverage holds the hosts with at least one probe that provably never
	// left this machine: a dial that failed locally (no sockets, no permission)
	// or a raw send that errored. Their ports were not all tested, so they keep
	// an unknown filtered count. See addUnansweredHosts.
	unknownCoverage sync.Map
	// startedAtCheckpoint is true when this runner was built from a resume file
	// with a retry already behind it, which means the passes before it were never
	// probed here. See enableFilteredCount.
	startedAtCheckpoint bool
	// verifyDroppedHosts holds the hosts whose open ports --verify did not
	// confirm. Their entry disappears from the result, so without this they look
	// like hosts that answered nothing. See addUnansweredHosts.
	verifyDroppedHosts sync.Map
	// templatePorts are the scanner's shared port objects, named once in
	// NewRunner. A result that owns its own ports is named as it arrives; these
	// are skipped there so nothing shared is written mid-scan. See nameResultPorts.
	templatePorts map[*port.Port]struct{}
	// portStatesFor and portStatesCache memoize portStates for one result set,
	// since the console, file and nmap outputs all need the same view.
	portStatesMu    sync.Mutex
	portStatesFor   *result.Result
	portStatesCache map[string]hostPortStates

	unique gcache.Cache[string, struct{}]

	// hasHostnames is set when at least one target resolves from a hostname
	// (as opposed to a literal IP/CIDR/ASN). When false the output path can
	// skip the disk-backed IP->hostname lookups entirely and emit IPs directly.
	hasHostnames atomic.Bool

	// csvHeaderOnce guards the live CSV header so it is written exactly once per
	// run rather than once per onReceive call (which is per result).
	csvHeaderOnce sync.Once

	// verifyReplay is set only while handleOutput replays the post-verification
	// result set through onReceive. In --verify mode live results are unverified,
	// so onReceive suppresses them during the scan and emits only this replay.
	verifyReplay atomic.Bool

	// scanStartTime records when enumeration began, used for nmap-compatible
	// XML/greppable output timestamps and elapsed time.
	scanStartTime time.Time

	fpTargetCh chan fingerprint.Target
	// fpQueue decouples the scan hot path from the fingerprint workers so fast
	// discovery never blocks the scan nor silently drops -sV targets.
	fpQueue           *fpQueue
	fpDone            chan struct{}
	fpServices        map[string]*port.Service
	fpHosts           map[string]*result.HostResult
	fpOutput          bool
	fpFileStarted     bool
	fpEmitted         map[string]struct{}
	fpFileEmitted     map[string]struct{}
	fpMACs            map[string]string
	fpCSVFileHeader   bool
	fpCSVStdoutHeader bool
	fpWaitMu          sync.Mutex
	fpOutputOnce      sync.Once
	// outputErr holds the first failure to create or write an output file or its
	// folder. The scan keeps writing whatever it can, and the run reports the
	// failure at its end: a caller that asked for a file and did not get one must
	// not read the run as a success.
	outputErr   atomic.Value
	outputErrMu sync.Mutex
	fpMu        sync.Mutex
	fpCancel    context.CancelFunc
	// probeDB is the parsed nmap-service-probes database, shared
	// between service version detection (-sV) and the UDP probe
	// injection path (-uP). It is nil until one of those features
	// triggers a successful load.
	probeDB *fingerprint.ProbeDB

	// enqueueRaw queues one raw port probe, enqueueOnScanner outside tests.
	// Tests replace it to see which probes a scan loop sends without raw
	// sockets.
	enqueueRaw func(ip string, p *port.Port)
}

type Target struct {
	Ip   string
	Cidr string
	Fqdn string
	Port string
}

// NewRunner creates a new runner struct instance by parsing
// the configuration options, configuring sources, reading lists, etc
func NewRunner(options *Options) (*Runner, error) {
	options.configureOutput()

	// automatically disable host discovery when no more than two ports for scan are provided
	ports, err := ParsePorts(options)
	if err != nil {
		return nil, fmt.Errorf("could not parse ports: %s", err)
	}

	options.configureHostDiscovery(ports)

	// default to ipv4 and ipv6 if no ipversion was specified
	if len(options.IPVersion) == 0 {
		options.IPVersion = []string{scan.IPv4, scan.IPv6}
	}

	// A non-positive -retries would leave the scan loop with zero passes, so no
	// probe is sent and the run reports no ports at all; treat it as unset.
	if options.Retries < 1 {
		options.Retries = DefaultRetriesSynScan
	}
	if options.ResumeCfg == nil {
		options.ResumeCfg = NewResumeCfg()
	}
	// Snapshot the checkpoint now: the retry counter is updated as passes run, so
	// reading it later cannot tell a resumed run from a fresh one.
	startedAtCheckpoint := options.ResumeCfg.Retry > 0
	if options.Threads == 0 {
		options.Threads = DefaultThreadsNum
	}
	if options.TxWorkers == 0 {
		options.TxWorkers = 1
	}
	if options.DnsOrder == "" {
		options.DnsOrder = "l"
	}
	runner := &Runner{
		options:             options,
		startedAtCheckpoint: startedAtCheckpoint,
	}
	runner.enqueueRaw = runner.enqueueOnScanner

	dnsOptions := dnsx.DefaultOptions
	dnsOptions.MaxRetries = runner.options.Retries
	dnsOptions.Hostsfile = true
	if sliceutil.Contains(options.IPVersion, scan.IPv6) {
		dnsOptions.QuestionTypes = append(dnsOptions.QuestionTypes, dns.TypeAAAA)
	}
	if len(runner.options.baseResolvers) > 0 {
		dnsOptions.BaseResolvers = runner.options.baseResolvers
	}
	dnsclient, err := dnsx.New(dnsOptions)
	if err != nil {
		return nil, err
	}
	runner.dnsclient = dnsclient

	if options.Proxy != "" && strings.Contains(options.DnsOrder, "p") {
		proxyDnsOptions := dnsx.DefaultOptions
		proxyDnsOptions.MaxRetries = runner.options.Retries
		proxyDnsOptions.Hostsfile = true
		if sliceutil.Contains(options.IPVersion, scan.IPv6) {
			proxyDnsOptions.QuestionTypes = append(proxyDnsOptions.QuestionTypes, dns.TypeAAAA)
		}
		if len(runner.options.baseResolvers) > 0 {
			proxyDnsOptions.BaseResolvers = runner.options.baseResolvers
		}

		proxyURL := options.Proxy
		if !strings.Contains(proxyURL, "://") {
			proxyURL = "socks5://" + proxyURL
		}
		if options.ProxyAuth != "" {
			if u, err := url.Parse(proxyURL); err == nil {
				creds := strings.SplitN(options.ProxyAuth, ":", 2)
				if len(creds) == 2 {
					u.User = url.UserPassword(creds[0], creds[1])
					proxyURL = u.String()
				}
			}
		}
		proxyDnsOptions.Proxy = proxyURL
		dnsclientProxy, err := dnsx.New(proxyDnsOptions)
		if err != nil {
			return nil, err
		}
		runner.dnsclientProxy = dnsclientProxy
	}

	userExcludedIps, err := runner.parseExcludedIps(options)
	if err != nil {
		return nil, err
	}
	excludedIps := append(slices.Clone(nonUnicastRanges), userExcludedIps...)

	// The scanner's ranger adds excludedIps to a library caller's deny list.
	// Scan-time checks need that list as well: a CIDR target passes the ranger
	// as long as the address it starts with is allowed.
	deniedIps := slices.Clone(excludedIps)
	if options.NetworkPolicyOptions != nil {
		deniedIps = append(deniedIps, options.NetworkPolicyOptions.DenyList...)
	}
	excludedIpsNP, err := networkpolicy.New(networkpolicy.Options{
		DenyList: deniedIps,
	})
	if err != nil {
		return nil, err
	}
	runner.excludedIpsNP = excludedIpsNP

	excludedPorts, err := parsePortsSlice(options.ExcludePorts)
	if err != nil {
		return nil, fmt.Errorf("could not read exclusion ports: %s", err)
	}
	runner.excludedTCPPorts = make(map[int]struct{})
	for _, p := range excludedPorts {
		if p.Protocol == protocol.TCP {
			runner.excludedTCPPorts[p.Port] = struct{}{}
		}
	}

	runner.streamChannel = make(chan Target)

	// Bounded LRU for output de-duplication of ip:port (and host:port) lines.
	// Duplicates come from scan retries and target retransmissions; a generous
	// LRU window absorbs them while keeping memory flat on huge scans. LRU is
	// preferred over a bloom filter here because an eviction only risks a benign
	// repeated line, whereas a bloom false-positive would drop a real result.
	uniqueCache := gcache.New[string, struct{}](defaultUniqueCacheSize).LRU().Build()
	runner.unique = uniqueCache

	scanOpts := &scan.Options{
		Timeout:              options.GetTimeout(),
		Retries:              options.Retries,
		Rate:                 options.Rate,
		PortThreshold:        options.PortThreshold,
		ExcludeCdn:           options.ExcludeCDN,
		OutputCdn:            options.OutputCDN,
		ExcludedIps:          excludedIps,
		Proxy:                options.Proxy,
		ProxyAuth:            options.ProxyAuth,
		Stream:               options.Stream,
		OnReceive:            options.OnReceive,
		ScanType:             options.ScanType,
		NetworkPolicyOptions: options.NetworkPolicyOptions,
		PortState:            options.PortState,
	}

	if scanOpts.OnReceive == nil {
		scanOpts.OnReceive = runner.onReceive
	}

	if options.ServiceVersion {
		scan.EnableTLSDetection = true
	}

	scanner, err := scan.NewScanner(scanOpts)
	if err != nil {
		return nil, err
	}
	runner.scanner = scanner
	runner.options.ScanType = scanner.ScanType

	runner.scanner.Ports = ports
	// -sD names the ports before any probe is sent: the scanner shares these
	// pointers with every host, so naming them later would race, and naming them
	// here means every output format and the stored result carry the name.
	runner.namePorts(runner.scanner.Ports)

	if options.EnableProgressBar {
		// Copy the package defaults instead of editing them: they are global, so
		// one run's port would leak into the next runner in the same process.
		statsOptions := clistats.DefaultOptions
		statsOptions.ListenPort = options.MetricsPort
		// -mp 0 keeps the metrics endpoint off even with -stats. Left on, the
		// engine would fall back to a random free port and serve /metrics where
		// nobody asked for it.
		statsOptions.Web = options.MetricsPort != 0
		stats, err := clistats.NewWithOptions(context.Background(), &statsOptions)
		if err != nil {
			gologger.Warning().Msgf("Couldn't create progress engine: %s\n", err)
		} else {
			runner.stats = stats
		}
	}

	return runner, nil
}

// finalJSONCSVToStdout reports whether handleOutput should print JSON/CSV
// results to stdout. In the common case onReceive already streams them live
// during the scan (and the Verify path replays through onReceive), so printing
// again here would duplicate every line. It only falls to handleOutput when the
// live path is intentionally suppressed: -sV emits enriched output after the
// scan, and nmap CLI defers JSON/CSV until after nmap integration.
func (r *Runner) finalJSONCSVToStdout() bool {
	return r.options.ServiceVersion || (r.options.NmapCLI != "" && (r.options.JSON || r.options.CSV))
}

// hostsForIP returns the hostnames to print for an IP. For scans whose inputs
// are pure IPs/CIDRs (no hostnames), it returns the IP directly and avoids the
// disk-backed Hosts lookup entirely.
func (r *Runner) hostsForIP(ip string) ([]string, error) {
	if !r.hasHostnames.Load() {
		return []string{ip}, nil
	}
	return r.scanner.IPRanger.GetHostsByIP(ip)
}

// recoverHostnames rewrites bare IPs in dt with hostnames recorded against the
// ip:port keys. It is a no-op for pure IP/CIDR scans (no hostname store).
func (r *Runner) recoverHostnames(ip string, ports []*port.Port, dt []string) {
	if !r.hasHostnames.Load() {
		return
	}
	for _, p := range ports {
		ipPort := net.JoinHostPort(ip, fmt.Sprint(p.Port))
		dtOthers, ok := r.scanner.IPRanger.Hosts.Get(ipPort)
		if !ok {
			// Passive results can surface on ports that were never registered
			// (reported by Shodan); fall back to the bare-IP key.
			dtOthers, ok = r.scanner.IPRanger.Hosts.Get(ip)
		}
		if !ok {
			continue
		}
		// metadata from several inputs resolving to the same key is
		// comma-joined; use the first entry before stripping its port
		otherName, _, _ := strings.Cut(string(dtOthers), ",")
		if name, _, err := net.SplitHostPort(otherName); err == nil {
			otherName = name
		}
		// the name is already emitted for this IP; rewriting the IP entry
		// would print it twice and drop the IP output
		if slices.Contains(dt, otherName) {
			continue
		}
		for idx, ipCandidate := range dt {
			if iputil.IsIP(ipCandidate) {
				dt[idx] = otherName
			}
		}
	}
}

// uniquePortKey identifies an emitted ip/port pair. TCP keeps the plain
// ip:port key; other protocols get a suffix so that udp/53 is not dropped as a
// duplicate of tcp/53.
func uniquePortKey(ip string, p *port.Port) string {
	key := net.JoinHostPort(ip, fmt.Sprint(p.Port))
	if p.Protocol != protocol.TCP {
		key += "/" + p.Protocol.String()
	}
	return key
}

// onReceive deduplicates discoveries, queues TCP fingerprints, and emits live results.
func (r *Runner) onReceive(hostResult *result.HostResult) {
	// Discovery ACK responses can be RSTs from closed ports. They are not
	// open endpoints and must not enter the service output stream.
	if r.options.ServiceVersion && r.scanner.ListenHandler.Phase.Is(scan.HostDiscovery) {
		return
	}
	if !ipMatchesIpVersions(hostResult.IP, r.options.IPVersion...) {
		return
	}

	// A result can own its ports rather than share the scanner's list: a raw SYN
	// or UDP response, a passive source, an explicit host:port target. Those are
	// named here, before the live output and the store see them.
	r.nameResultPorts(hostResult.Ports)

	// In --verify mode the results streamed during the scan are unverified. Drop
	// them here (this also covers the raw SYN path, whose TCPResultWorker calls
	// OnReceive unconditionally) so only the verified replay reaches stdout and the
	// unique cache, keeping stdout consistent with the file output.
	if r.options.Verify && !r.verifyReplay.Load() {
		return
	}

	dt, err := r.hostsForIP(hostResult.IP)
	if err != nil {
		return
	}

	// A receive event may carry multiple ports (e.g. --verify replays the
	// full HostResult). Keep only the ports we have not emitted yet instead
	// of dropping the whole host the moment its first port was already seen.
	newPorts := make([]*port.Port, 0, len(hostResult.Ports))
	for _, p := range hostResult.Ports {
		// The version engine speaks TCP. Other protocols remain in final output
		// and must not claim the deduplication key of a TCP endpoint.
		if r.options.ServiceVersion && p.Protocol != protocol.TCP {
			continue
		}
		if r.unique.Has(uniquePortKey(hostResult.IP, p)) {
			continue
		}
		newPorts = append(newPorts, p)
	}
	if len(newPorts) == 0 {
		return
	}
	// shallow-copy so we don't mutate the caller's HostResult slice
	hr := *hostResult
	hr.Ports = newPorts
	hostResult = &hr

	// recover hostnames from ip:port combination
	r.recoverHostnames(hostResult.IP, hostResult.Ports, dt)
	for _, p := range hostResult.Ports {
		_ = r.unique.Set(uniquePortKey(hostResult.IP, p), struct{}{})
	}

	// Feed on-the-fly service detection. The queue never drops targets, so -sV
	// stays complete even when discovery outpaces the fingerprint workers. When
	// the backlog hits its memory ceiling, push blocks here and backpressure
	// reaches TCPResultWorker (not the SYN TX path directly).
	r.fpMu.Lock()
	fpq := r.fpQueue
	r.fpMu.Unlock()
	if fpq != nil {
		hostname := hostResult.IP
		for _, h := range dt {
			if h != "ip" && h != hostResult.IP {
				hostname = h
				break
			}
		}
		// TLS is only actually probed on the CONNECT-scan path (scan.ConnectPort,
		// gated by scan.EnableTLSDetection). Raw SYN scanning never opens a real
		// connection, and passive (Shodan-sourced) ports are never probed at all,
		// so p.TLS is just its false zero value on both paths - telling the
		// fingerprint engine TLSChecked in that case would make it trust a "not
		// TLS" that was never actually checked, and it would silently stop trying
		// TLS handshakes against real HTTPS/TLS ports.
		tlsChecked := !r.options.Passive && !r.options.shouldUseRawPackets()
		for _, p := range hostResult.Ports {
			key := net.JoinHostPort(hostResult.IP, strconv.Itoa(p.Port))
			hr := *hostResult
			pc := *p
			hr.Ports = []*port.Port{&pc}
			r.fpMu.Lock()
			if r.fpHosts != nil {
				r.fpHosts[key] = &hr
			}
			r.fpMu.Unlock()
			fpq.push(fingerprint.Target{
				Host:        hostname,
				IP:          hostResult.IP,
				Port:        p.Port,
				TLSDetected: p.TLS, //nolint:staticcheck // deprecated but still set by scan layer
				TLSChecked:  tlsChecked,
			})
		}
	}

	// Skip live output for -sV (enriched output in handleOutput)
	if r.options.ServiceVersion {
		return
	}

	// Skip immediate JSON/CSV output if nmap CLI is specified to postpone until after nmap integration
	if r.options.NmapCLI != "" && (r.options.JSON || r.options.CSV) {
		return
	}

	buffer := bytes.Buffer{}
	writer := csv.NewWriter(&buffer)
	for _, host := range dt {
		buffer.Reset()
		if host == "ip" {
			host = hostResult.IP
		}

		isCDNIP, cdnName, _ := r.scanner.CdnCheck(hostResult.IP)
		// console output
		if r.options.JSON || r.options.CSV {
			data := &Result{IP: hostResult.IP, TimeStamp: time.Now().UTC(), MacAddress: hostResult.MacAddress, MacVendor: vendorFromMAC(hostResult.MacAddress)}
			if r.options.OutputCDN {
				data.IsCDNIP = isCDNIP
				data.CDNName = cdnName
			}
			if host != hostResult.IP {
				data.Host = host
			}
			for _, p := range hostResult.Ports {
				data.Port = p.Port
				data.Protocol = p.Protocol.String()
				//nolint
				data.TLS = p.TLS
				// The live stream skipped the service fields, so a port named by
				// -sV or -sD reached stdout without its name.
				copyServiceFields(data, p.Service)
				if r.options.JSON {
					b, err := data.JSON(r.options.ExcludeOutputFields)
					if err != nil {
						continue
					}
					_, _ = fmt.Fprintf(&buffer, "%s\n", b)
				} else if r.options.CSV {
					r.csvHeaderOnce.Do(func() {
						_ = writeCSVHeaders(data, writer, r.options.ExcludeOutputFields)
					})
					_ = writeCSVRow(data, writer, r.options.ExcludeOutputFields)
				}
			}
		}
		if !r.options.DisableStdout {
			if r.options.JSON {
				gologger.Silent().Msgf("%s", buffer.String())
			} else if r.options.CSV {
				writer.Flush()
				gologger.Silent().Msgf("%s", buffer.String())
			} else {
				for _, p := range hostResult.Ports {
					if host != hostResult.IP {
						hostPort := uniquePortKey(host, p)
						if r.unique.Has(hostPort) {
							continue
						}
						_ = r.unique.Set(hostPort, struct{}{})
					}
					line := net.JoinHostPort(host, strconv.Itoa(p.Port))
					if serviceInfo := formatServiceInfo(p.Service); serviceInfo != "" {
						line += " [" + serviceInfo + "]"
					}
					if r.options.OutputCDN && isCDNIP {
						line += " [" + cdnName + "]"
					}
					gologger.Silent().Msgf("%s\n", line)
				}
			}
		}
	}
}

// RunEnumeration runs the ports enumeration flow on the targets specified
func (r *Runner) RunEnumeration(pctx context.Context) error {
	ctx, cancel := context.WithCancel(pctx)
	defer cancel()

	r.scanStartTime = time.Now()
	// Reset per-enumeration state so a reused Runner (SDK) writes a fresh CSV
	// header and does not suppress IP:port pairs seen in a previous scan.
	r.csvHeaderOnce = sync.Once{}
	r.unique = gcache.New[string, struct{}](defaultUniqueCacheSize).LRU().Build()
	// A reused Runner must not carry the previous scan's completion state: a
	// finished scan of its own derives filtered counts, an interrupted one does not.
	r.scanFinished.Store(false)
	r.countFiltered.Store(false)
	r.unknownCoverage.Clear()
	r.verifyDroppedHosts.Clear()
	// A raw SYN dropped before it left this machine (IPv6, or IPv4 off the fast
	// sender) is unknown coverage too, as a failed fast send already is.
	if r.scanner != nil && r.scanner.ListenHandler != nil {
		r.scanner.ListenHandler.OnSynDrop = r.recordUnknownCoverage
	}
	// The port-state view is memoized per result object; a reused Runner can
	// hand the next enumeration the same object, so drop the cached counts.
	r.resetPortStatesCache()
	// A reused Runner must not report the previous scan's output failure as this
	// scan's: each enumeration keeps the first failure of its own.
	r.outputErrMu.Lock()
	r.outputErr = atomic.Value{}
	r.outputErrMu.Unlock()

	if privileges.IsPrivileged && r.options.ScanType == SynScan {
		// Set values if those were specified via cli, errors are fatal
		if r.options.SourceIP != "" {
			err := r.SetSourceIP(r.options.SourceIP)
			if err != nil {
				return err
			}
		}
		if r.options.Interface != "" {
			err := r.SetInterface(r.options.Interface)
			if err != nil {
				return err
			}
		}
		if r.options.SourcePort != "" {
			err := r.SetSourcePort(r.options.SourcePort)
			if err != nil {
				return err
			}
		}
		r.BackgroundWorkers(ctx)
	}

	r.initServiceDetection(ctx)
	// Always tear down fingerprint workers, including early returns (Load
	// failure, OnlyHostDiscovery, handleNmap error). waitServiceDetection is
	// idempotent once fpQueue is nil, so the explicit call sites below remain
	// safe and still merge results before output.
	defer func() {
		if r.scanner != nil {
			r.waitServiceDetection(r.scanner.ScanResults)
		}
	}()
	r.initUDPProbes()

	if r.options.Stream {
		go r.Load() //nolint
	} else {
		err := r.Load()
		if err != nil {
			return err
		}
	}

	// automatically adjust rate limit if proxy is used
	if r.options.Proxy != "" {
		r.options.Rate = limits.RateLimitWithProxy(r.options.Rate)
	}

	shouldDiscoverHosts := r.options.shouldDiscoverHosts()
	shouldUseRawPackets := r.options.shouldUseRawPackets()
	r.scanner.LocalDialFailures.Store(0)
	defer r.warnPossibleLoss(scan.CaptureDrops())

	// Scan workers
	scanConcurrency := r.options.Rate
	if !shouldUseRawPackets {
		// Connect scan opens one socket per in-flight probe. Raise the open
		// file limit to the hard limit and cap concurrency to what it allows,
		// so the default rate does not trip "too many open files".
		if soft := raiseOpenFileLimit(); soft > 0 {
			if capped := connectConcurrency(r.options.Rate, soft); capped < scanConcurrency {
				gologger.Info().Msgf("Capping connect concurrency to %d (open file limit %d)\n", capped, soft)
				scanConcurrency = capped
			}
		}
	}
	r.wgscan = sizedwaitgroup.New(scanConcurrency)
	r.limiter = ratelimit.New(context.Background(), uint(r.options.Rate), time.Second)

	if shouldDiscoverHosts && shouldUseRawPackets {
		// perform host discovery
		showHostDiscoveryInfo()
		r.scanner.ListenHandler.Phase.Set(scan.HostDiscovery)
		// shrinks the ips to the minimum amount of cidr
		_, targetsV4, targetsv6, _, err := r.GetTargetIps(r.getPreprocessedIps)
		if err != nil {
			return err
		}

		discoverCidr := func(cidr *net.IPNet) {
			ipStream, _ := mapcidr.IPAddressesAsStream(cidr.String())
			for ip := range ipStream {
				if !r.isExcluded(ip) {
					r.handleHostDiscovery(ip)
				}
			}
		}

		for _, target4 := range targetsV4 {
			discoverCidr(target4)
		}
		for _, target6 := range targetsv6 {
			discoverCidr(target6)
		}

		if r.options.WarmUpTime > 0 {
			time.Sleep(time.Duration(r.options.WarmUpTime) * time.Second)
		}

		if r.options.ShowDeadHosts {
			// re-stream the same targets instead of holding every probed ip in
			// memory; dead hosts are the streamed targets that never responded.
			r.calculateDeadHosts(targetsV4, targetsv6)
		}

		// check if we should stop here or continue with full scan
		if r.options.OnlyHostDiscovery {
			r.handleOutput(r.scanner.HostDiscoveryResults)
			return nil
		}
	}
	payload := r.options.ConnectPayload
	switch {
	case r.options.Stream && !r.options.Passive: // stream active
		showNetworkCapabilities(r.options)
		r.scanner.ListenHandler.Phase.Set(scan.Scan)
		ctx, stopScan := r.withMaxRuntime(ctx)
		defer stopScan()

		handleStreamIp := func(target string, port *port.Port) bool {
			if r.isExcluded(target) {
				return false
			}
			if r.scanner.ScanResults.HasSkipped(target) {
				return false
			}
			if r.options.PortThreshold > 0 && r.scanner.ScanResults.GetPortCount(target) >= r.options.PortThreshold {
				hosts, _ := r.scanner.IPRanger.GetHostsByIP(target)
				gologger.Info().Msgf("Skipping %s %v, Threshold reached \n", target, hosts)
				r.scanner.ScanResults.AddSkipped(target)
				return false
			}
			if shouldUseRawPackets {
				r.RawSocketEnumeration(ctx, target, port)
			} else {
				r.wgscan.Add()
				go r.handleHostPort(ctx, target, payload, port)
			}
			return true
		}

	streamLoop:
		for {
			select {
			case <-ctx.Done():
				// Drain so the input producer can finish and close the channel.
				go func() {
					for range r.streamChannel {
					}
				}()
				break streamLoop
			case target, ok := <-r.streamChannel:
				if !ok {
					break streamLoop
				}
				if err := r.scanner.IPRanger.Add(target.Cidr); err != nil {
					gologger.Warning().Msgf("Couldn't track %s in scan results: %s\n", target, err)
				}
				stopped, err := eachCIDRAddress(ctx, target.Cidr, func(ip string) bool {
					for _, port := range r.scanner.Ports {
						if ctx.Err() != nil {
							return false
						}
						if !handleStreamIp(ip, port) {
							break
						}
					}
					return ctx.Err() == nil
				})
				if err == nil {
					if stopped || ctx.Err() != nil {
						// Remaining targets are finite. Drain them so the input
						// producer can finish. Address generation already stopped.
						go func() {
							for range r.streamChannel {
							}
						}()
						break streamLoop
					}
				} else if target.Ip != "" && target.Port != "" && ctx.Err() == nil {
					pp, _ := strconv.Atoi(target.Port)
					handleStreamIp(target.Ip, &port.Port{Port: pp, Protocol: protocol.TCP})
				}
			}
		}
		r.wgscan.Wait()
		stopScan()

		time.Sleep(time.Duration(r.options.WarmUpTime) * time.Second)

		r.waitServiceDetection(r.scanner.ScanResults)
		r.handleOutput(r.scanner.ScanResults)
		return nil
	case r.options.Stream && r.options.Passive: // stream passive
		showNetworkCapabilities(r.options)
		passiveSources, err := newPassiveService(r.options)
		if err != nil {
			// let the input producer finish
			go func() {
				for range r.streamChannel {
				}
			}()
			return err
		}
		useInternetDB := r.options.usesInternetDB()
		// create retryablehttp instance
		httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
		r.scanner.ListenHandler.Phase.Set(scan.Scan)
		for target := range r.streamChannel {
			// ip:port targets carry no CIDR; derive one from the IP, since
			// IPAddressesAsStream on an empty CIDR returns no usable channel.
			cidr := target.Cidr
			if cidr == "" && target.Ip != "" {
				if c := iputil.ToCidr(target.Ip); c != nil {
					cidr = c.String()
				}
			}
			if cidr == "" {
				gologger.Warning().Msgf("Couldn't derive a CIDR for target %s:%s\n", target.Ip, target.Port)
				continue
			}
			if err := r.scanner.IPRanger.Add(cidr); err != nil {
				gologger.Warning().Msgf("Couldn't track %s in scan results: %s\n", target, err)
			}
			if passiveSources != nil {
				r.wgscan.Add()
				go func(cidr string) {
					defer r.wgscan.Done()
					r.queryPassiveSources(ctx, passiveSources, cidr)
				}(cidr)
			}
			if !useInternetDB {
				continue
			}
			ipStream, _ := mapcidr.IPAddressesAsStream(cidr)
			for ip := range ipStream {
				if r.isExcluded(ip) {
					continue
				}
				r.wgscan.Add()
				go func(ip string) {
					defer r.wgscan.Done()

					// obtain ports from shodan idb
					shodanURL := fmt.Sprintf(shodanidb.URL, url.QueryEscape(ip))
					request, err := retryablehttp.NewRequest(http.MethodGet, shodanURL, nil)
					if err != nil {
						gologger.Warning().Msgf("Couldn't create http request for %s: %s\n", ip, err)
						return
					}
					r.limiter.Take()
					response, err := httpClient.Do(request)
					if err != nil {
						gologger.Warning().Msgf("Couldn't retrieve http response for %s: %s\n", ip, err)
						return
					}
					defer func() { _ = response.Body.Close() }()
					if response.StatusCode != http.StatusOK {
						gologger.Warning().Msgf("Couldn't retrieve data for %s, server replied with status code: %d\n", ip, response.StatusCode)
						return
					}

					// unmarshal the response
					data := &shodanidb.ShodanResponse{}
					if err := json.NewDecoder(response.Body).Decode(data); err != nil {
						gologger.Warning().Msgf("Couldn't unmarshal json data for %s: %s\n", ip, err)
						return
					}

					r.addPassivePorts(ip, data.Ports)
				}(ip)
			}
		}
		r.wgscan.Wait()

		// Validate the hosts if the user has asked for second step validation
		if r.options.Verify {
			r.ConnectVerification()
		}

		// handle nmap first to integrate service information
		if err := r.handleNmap(); err != nil {
			return err
		}

		r.waitServiceDetection(r.scanner.ScanResults)

		// then handle output with enhanced service information
		r.handleOutput(r.scanner.ScanResults)
		return nil
	default:
		showNetworkCapabilities(r.options)

		ipsCallback := r.getPreprocessedIps
		if shouldDiscoverHosts && shouldUseRawPackets {
			if r.scanner.HostDiscoveryResults.HasIPS() {
				ipsCallback = r.getHostDiscoveryIps
			} else {
				gologger.Warning().Msgf("Host discovery found no live hosts, scanning all targets")
			}
		}

		// shrinks the ips to the minimum amount of cidr
		targets, targetsV4, targetsv6, targetsWithPort, err := r.GetTargetIps(ipsCallback)
		if err != nil {
			return err
		}
		r.enableFilteredCount(targetsWithPort)
		// The probed targets are kept so -port-state can report a host whose every
		// probe went unanswered: such a host never enters the result, so it had no
		// closed port to seed it and its filtered count was never reported. Only
		// kept when a filtered count can be derived, since nothing else reads them.
		if r.countFiltered.Load() {
			r.scanTargets4, r.scanTargets6 = targetsV4, targetsv6
		} else {
			r.scanTargets4, r.scanTargets6 = nil, nil
		}
		var targetsCount, portsCount, targetsWithPortCount uint64
		for _, target := range append(targetsV4, targetsv6...) {
			if target == nil {
				continue
			}
			targetsCount += mapcidr.AddressCountIpnet(target)
		}
		portsCount = uint64(len(r.scanner.Ports))
		targetsWithPortCount = uint64(len(targetsWithPort))

		r.scanner.ListenHandler.Phase.Set(scan.Scan)
		ctx, stopScan := r.withMaxRuntime(ctx)
		defer stopScan()

		Range := targetsCount * portsCount

		if r.options.EnableProgressBar {
			r.stats.AddStatic("ports", portsCount)
			r.stats.AddStatic("hosts", targetsCount)
			r.stats.AddStatic("retries", r.options.Retries)
			r.stats.AddStatic("startedAt", time.Now())
			r.stats.AddCounter("packets", uint64(0))
			r.stats.AddCounter("errors", uint64(0))
			r.stats.AddCounter("total", Range*uint64(r.options.Retries)+targetsWithPortCount)
			r.stats.AddStatic("hosts_with_port", targetsWithPortCount)
			if err := r.stats.Start(); err != nil {
				gologger.Warning().Msgf("Couldn't start statistics: %s\n", err)
			} else if r.stats.Options.ListenPort > 0 {
				// clistats moves to a free port when the requested one is taken.
				gologger.Info().Msgf("Metrics available at http://%s:%d/metrics\n", r.stats.Options.ListenHost, r.stats.Options.ListenPort)
			}
		}

		flushFailed := false
		if r.options.SmartScan {
			// Predictive scan: two-phase priority-ordered scan of the
			// user's port list, reordered by the correlation model.
			r.runPredictiveScan(ctx, targets, targetsWithPort, shouldUseRawPackets)
		} else {
			// Fast SYN sender: bypasses gopacket serialization, per-packet route
			// lookups and the single-writer channel. Falls back to the standard
			// path for connect scans, IPv6 targets and ethernet framing.
			var synSender *SYNSender
			var tgtIdx *targetIndex
			var synPacer *pacer
			if shouldUseRawPackets {
				tgtIdx = buildTargetIndex(targets)
				if s, err := newSYNSender(r.scanner.ListenHandler); err != nil {
					gologger.Debug().Msgf("fast SYN sender unavailable (%s), using standard path\n", err)
				} else {
					synSender = s
					synPacer = newPacer(r.options.Rate)
					synPacer.flush = s.flushQueued
					gologger.Info().Msgf("fast SYN sender active (direct raw socket)")
				}
			}

			// Multi-core transmit senders are opened once and reused across all
			// retries; opening/closing every worker socket per retry was pure churn.
			useFastTx := synSender != nil && r.options.TxWorkers > 1 && !r.options.Resume
			var txSenders []*SYNSender
			if useFastTx {
				txSenders = r.buildTxSenders(synSender, int64(Range))
				defer closeTxSenders(txSenders)
			}

			// Retries are performed regardless of the previous scan results due to network unreliability
			scanCancelled := false
			for currentRetry := 0; currentRetry < r.options.Retries; currentRetry++ {
				if scanCancelled {
					break
				}
				if currentRetry < r.options.ResumeCfg.Retry {
					gologger.Debug().Msgf("Skipping Retry: %d\n", currentRetry)
					continue
				}

				// Use current time as seed, unless an explicit/shard seed applies.
				// Sharded nodes must share a seed so their slices are disjoint.
				currentSeed := r.options.shardSeed(time.Now().UnixNano())
				r.options.ResumeCfg.RLock()
				if r.options.ResumeCfg.Seed > 0 {
					currentSeed = r.options.ResumeCfg.Seed
				}
				r.options.ResumeCfg.RUnlock()

				// keep track of current retry and seed for resume
				r.options.ResumeCfg.Lock()
				r.options.ResumeCfg.Retry = currentRetry
				r.options.ResumeCfg.Seed = currentSeed
				r.options.ResumeCfg.Unlock()

				// Scan in priority tiers, permuting within each tier rather than
				// across the whole range, so the most likely open ports stay early
				// regardless of how wide the range is. A single-tier plan reproduces
				// the previous uniform ordering exactly. See porttiers.go.
				tiers := buildPortTiers(r.scanner.Ports, !r.options.NoPortPriority)
				if tiers.totalTiers() > 1 {
					gologger.Debug().Msgf("Scanning in %d priority tiers\n", tiers.totalTiers())
				}

				// indexBase keeps the index space contiguous across tiers, so shard
				// slicing and resume bookkeeping stay monotonic and disjoint.
				var indexBase int64
				for _, tierPortIdx := range tiers {
					if scanCancelled {
						break
					}
					tierPortsCount := int64(len(tierPortIdx))
					if tierPortsCount == 0 {
						continue
					}
					tierRange := int64(targetsCount) * tierPortsCount
					b := blackrock.New(tierRange, currentSeed)

					if useFastTx {
						// Multi-core transmit: fan the fast SYN sends across N
						// workers, each with its own socket, batch and rate slice.
						// Resume relies on serial per-index bookkeeping, so it falls
						// back to the single-worker loop below.
						if err := r.runFastTx(ctx, b, tierRange, indexBase, tierPortIdx, targets, tgtIdx, txSenders, payload, shouldUseRawPackets); err != nil {
							flushFailed = true
						}
						// runFastTx returns early on cancellation; propagate it so we do
						// not re-open the worker sockets for every remaining retry.
						select {
						case <-ctx.Done():
							scanCancelled = true
						default:
						}
						indexBase += tierRange
						continue
					}

					for local := int64(0); local < tierRange; local++ {
						index := indexBase + local
						select {
						case <-ctx.Done():
							scanCancelled = true
						default:
						}
						if scanCancelled {
							break
						}
						// Distributed sharding: each node only handles its slice of
						// the index space. The shared seed makes the slices disjoint.
						if !r.options.inShard(index) {
							continue
						}
						xxx := b.Shuffle(local)
						ipIndex := xxx / tierPortsCount
						portIndex := tierPortIdx[int(xxx%tierPortsCount)]

						// fast IPv4 generation (uint32 math) when the fast sender is
						// active; otherwise fall back to the big.Int-based PickIP.
						var (
							dstIP4 [4]byte
							isV4   bool
							ip     string
							srcSum uint32
						)
						if synSender != nil {
							dstIP4, ip, srcSum, isV4 = tgtIdx.pickIPv4(ipIndex)
						}
						if ip == "" {
							ip = r.PickIP(targets, ipIndex)
						}

						if r.skipHost(ip) {
							continue
						}

						port := r.PickPort(portIndex)

						r.options.ResumeCfg.RLock()
						resumeCfgIndex := r.options.ResumeCfg.Index
						r.options.ResumeCfg.RUnlock()
						if index < resumeCfgIndex {
							gologger.Debug().Msgf("Skipping \"%s:%d\": Resume - Port scan already completed\n", ip, port.Port)
							continue
						}

						// resume cfg logic
						r.options.ResumeCfg.Lock()
						r.options.ResumeCfg.Index = index
						r.options.ResumeCfg.Unlock()

						if shouldUseRawPackets {
							if synSender != nil && isV4 && port.Protocol == protocol.TCP {
								if !r.sendFastSYN(ctx, synSender, synPacer, dstIP4, srcSum, ip, port) {
									scanCancelled = true
									break
								}
							} else {
								r.enumerateRaw(ctx, ip, port, rawWait(synPacer, r.takeLimiter))
							}
						} else {
							r.wgscan.Add()
							go r.handleHostPort(ctx, ip, payload, port)
						}
						if r.options.EnableProgressBar {
							r.stats.IncrementCounter("packets", 1)
						}
					}
					indexBase += tierRange
				}

				// handle the ip:port combination
				for twpIndex, targetWithPort := range targetsWithPort {
					select {
					case <-ctx.Done():
						scanCancelled = true
					default:
					}
					if scanCancelled {
						break
					}
					// shard the explicit ip:port targets the same way as the
					// generated (host, port) space.
					if !r.options.inShard(int64(twpIndex)) {
						continue
					}
					ip, p, err := net.SplitHostPort(targetWithPort)
					if err != nil {
						gologger.Debug().Msgf("Skipping %s: %v\n", targetWithPort, err)
						continue
					}

					// naive port find
					pp, err := strconv.Atoi(p)
					if err != nil {
						gologger.Debug().Msgf("Skipping %s, could not cast port %s: %v\n", targetWithPort, p, err)
						continue
					}
					var portWithMetadata = port.Port{
						Port:     pp,
						Protocol: protocol.TCP,
					}

					// connect scan
					if shouldUseRawPackets {
						r.RawSocketEnumeration(ctx, ip, &portWithMetadata)
					} else {
						r.wgscan.Add()
						go r.handleHostPort(ctx, ip, payload, &portWithMetadata)
					}
					if r.options.EnableProgressBar {
						r.stats.IncrementCounter("packets", 1)
					}
				}

				// flush any SYN packets still queued in the batch sender
				if synSender != nil {
					if err := synSender.flush(); err != nil {
						if isCongestion(err) {
							synPacer.onCongestion()
						}
						gologger.Debug().Msgf("final flush failed: %s\n", err)
						flushFailed = true
					}
				}

				r.wgscan.Wait()

				r.options.ResumeCfg.Lock()
				if r.options.ResumeCfg.Seed > 0 {
					r.options.ResumeCfg.Seed = 0
				}
				if r.options.ResumeCfg.Index > 0 {
					// zero also the current index as we are restarting the scan
					r.options.ResumeCfg.Index = 0
				}
				r.options.ResumeCfg.Unlock()
			}
		}

		// Reaching here with the budget intact and no queued probe left unsent
		// means every target was probed, so -port-state can derive filtered counts.
		// A cancel, whether -max-runtime or an interrupt, or a failed final flush
		// leaves the flag clear and the counts unknown.
		r.finishSendPhase(ctx.Err(), flushFailed)

		// Sending is done; ending the budget here keeps warm-up and -sV from
		// tripping a false "results are partial" warning.
		stopScan()

		warmUpTime := 2 * time.Second
		if r.options.WarmUpTime > 0 {
			warmUpTime = time.Duration(r.options.WarmUpTime) * time.Second
		}

		time.Sleep(warmUpTime)

		r.scanner.ListenHandler.Phase.Set(scan.Done)

		// Validate the hosts if the user has asked for second step validation
		if r.options.Verify {
			r.ConnectVerification()
		}

		// handle nmap first to integrate service information
		if err := r.handleNmap(); err != nil {
			return err
		}

		r.waitServiceDetection(r.scanner.ScanResults)

		// then handle output with enhanced service information
		r.handleOutput(r.scanner.ScanResults)
		return nil
	}
}

func (r *Runner) getHostDiscoveryIps() (ips []*net.IPNet, ipsWithPort []string) {
	for ip := range r.scanner.HostDiscoveryResults.GetIPs() {
		ips = append(ips, iputil.ToCidr(string(ip)))
	}

	r.scanner.IPRanger.Hosts.Scan(func(ip, _ []byte) error {
		// ips with port are ignored during host discovery phase
		if cidr := iputil.ToCidr(string(ip)); cidr == nil {
			ipsWithPort = append(ipsWithPort, string(ip))
		}
		return nil
	})

	return
}

func (r *Runner) getPreprocessedIps() (cidrs []*net.IPNet, ipsWithPort []string) {
	r.scanner.IPRanger.Hosts.Scan(func(ip, _ []byte) error {
		if cidr := iputil.ToCidr(string(ip)); cidr != nil {
			cidrs = append(cidrs, cidr)
		} else {
			ipsWithPort = append(ipsWithPort, string(ip))
		}

		return nil
	})
	return
}

func (r *Runner) GetTargetIps(ipsCallback func() ([]*net.IPNet, []string)) (targets, targetsV4, targetsV6 []*net.IPNet, targetsWithPort []string, err error) {
	targets, targetsWithPort = ipsCallback()

	// shrinks the ips to the minimum amount of cidr
	targetsV4, targetsV6 = mapcidr.CoalesceCIDRs(targets)
	if len(targetsV4) == 0 && len(targetsV6) == 0 && len(targetsWithPort) == 0 {
		return nil, nil, nil, nil, errors.New("no valid ipv4 or ipv6 targets were found")
	}

	targets = make([]*net.IPNet, 0, len(targets))
	if r.options.ShouldScanIPv4() {
		targets = append(targets, targetsV4...)
	} else {
		targetsV4 = make([]*net.IPNet, 0)
	}

	if r.options.ShouldScanIPv6() {
		targets = append(targets, targetsV6...)
	} else {
		targetsV6 = make([]*net.IPNet, 0)
	}

	return targets, targetsV4, targetsV6, targetsWithPort, nil
}

// finishSendPhase records that the send phase reached its end with the budget
// intact and every queued probe transmitted. A cancelled scan or a failed final
// flush leaves probes unsent, so no derived filtered counts are reported.
func (r *Runner) finishSendPhase(ctxErr error, flushFailed bool) {
	if ctxErr == nil && !flushFailed {
		r.scanFinished.Store(true)
	}
}

func (r *Runner) ShowScanResultOnExit() {
	// handle nmap first to integrate service information
	if err := r.handleNmap(); err != nil {
		gologger.Fatal().Msgf("Could not run enumeration: %s\n", err)
	}

	r.waitServiceDetection(r.scanner.ScanResults)

	// then handle output with enhanced service information
	r.handleOutput(r.scanner.ScanResults)
}

// Close runner instance
func (r *Runner) Close() error {
	if err := os.RemoveAll(r.targetsFile); err != nil {
		return err
	}
	if err := r.scanner.IPRanger.Hosts.Close(); err != nil {
		return err
	}
	if r.options.EnableProgressBar {
		if err := r.stats.Stop(); err != nil {
			return err
		}
	}
	if r.scanner != nil {
		if err := r.scanner.Close(); err != nil {
			return err
		}
	}
	if r.limiter != nil {
		r.limiter.Stop()
	}
	if r.options.OnClose != nil {
		r.options.OnClose()
	}

	return nil
}

// PickIP randomly
func (r *Runner) PickIP(targets []*net.IPNet, index int64) string {
	for _, target := range targets {
		subnetIpsCount := int64(mapcidr.AddressCountIpnet(target))
		if index < subnetIpsCount {
			return r.PickSubnetIP(target, index)
		}
		index -= subnetIpsCount
	}

	return ""
}

func (r *Runner) PickSubnetIP(network *net.IPNet, index int64) string {
	ipInt, bits, err := mapcidr.IPToInteger(network.IP)
	if err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return ""
	}
	subnetIpInt := big.NewInt(0).Add(ipInt, big.NewInt(index))
	ip := mapcidr.IntegerToIP(subnetIpInt, bits)
	return ip.String()
}

func (r *Runner) PickPort(index int) *port.Port {
	return r.scanner.Ports[index]
}

func (r *Runner) ConnectVerification() {
	r.scanner.ListenHandler.Phase.Set(scan.Scan)
	// Cap concurrent verification dials at the same open-file-aware limit used
	// by the main connect scan, while still pacing with the configured rate.
	soft := raiseOpenFileLimit()
	swg := sizedwaitgroup.New(connectConcurrency(r.options.Rate, soft))
	limiter := ratelimit.New(context.Background(), uint(r.options.Rate), time.Second)
	defer limiter.Stop()

	verifiedResult := result.NewResult()

	for hostResult := range r.scanner.ScanResults.GetIPsPorts() {
		swg.Add()
		go func(hostResult *result.HostResult) {
			defer swg.Done()

			var results []*port.Port
			for _, p := range hostResult.Ports {
				limiter.Take()
				results = append(results, r.scanner.ConnectVerify(hostResult.IP, []*port.Port{p})...)
			}
			if len(results) < len(hostResult.Ports) && r.countFiltered.Load() {
				// Verification did not confirm every open port, so this host's
				// coverage is unknown: -port-state must not call it filtered.
				r.verifyDroppedHosts.Store(hostResult.IP, struct{}{})
			}
			verifiedResult.SetPorts(hostResult.IP, results)
			// PortThreshold marks a host Low after truncating its scan. Keep that
			// state through verification so consumers can distinguish a complete
			// sparse scan from a capped one. Low is metadata, not a reason to
			// erase the host before verification or OnResult.
			if hostResult.Confidence == confidence.Low {
				verifiedResult.AddSkipped(hostResult.IP)
			}
		}(hostResult)
	}

	swg.Wait()

	// verification only re-dials open ports; keep the resets the scan recorded
	verifiedResult.MergeClosedPorts(r.scanner.ScanResults)
	r.scanner.ScanResults = verifiedResult
}

func (r *Runner) BackgroundWorkers(ctx context.Context) {
	r.scanner.StartWorkers(ctx)
}

func (r *Runner) RawSocketHostDiscovery(ip string) {
	r.handleHostDiscovery(ip)
}

func (r *Runner) RawSocketEnumeration(ctx context.Context, ip string, p *port.Port) {
	r.enumerateRaw(ctx, ip, p, r.takeLimiter)
}

// takeLimiter admits one probe on the general limiter and gives up when ctx
// ends, so a probe waiting for a token does not outlive -max-runtime.
func (r *Runner) takeLimiter(ctx context.Context) bool {
	return r.limiter.TakeContext(ctx) == nil
}

// rawWait is the admission function for one raw probe. A live fast-scan
// pacer is the same budget the IPv4 SYN sender spends. Without one, the
// probe uses the general limiter.
func rawWait(p *pacer, fallback func(context.Context) bool) func(context.Context) bool {
	if p != nil {
		return p.wait
	}
	return fallback
}

// enumerateRaw enqueues one raw probe after wait admits it. Loops that also
// drive the fast SYN sender pass its pacer, so IPv6 and UDP probes share the
// IPv4 budget instead of drawing on a second, independent -rate.
func (r *Runner) enumerateRaw(ctx context.Context, ip string, p *port.Port, wait func(context.Context) bool) {
	select {
	case <-ctx.Done():
		return
	default:
		if r.skipPort(ip, p) {
			return
		}
		if !wait(ctx) {
			return
		}
		r.enqueueRaw(ip, p)
	}
}

// enqueueOnScanner queues one raw port probe on the scanner's send queue.
func (r *Runner) enqueueOnScanner(ip string, p *port.Port) {
	switch p.Protocol {
	case protocol.TCP:
		r.scanner.EnqueueTCP(ip, scan.Syn, p)
	case protocol.UDP:
		r.scanner.EnqueueUDP(ip, p)
	}
}

// sendFastSYN sends one SYN through the fast IPv4 sender on the pacer's
// budget, unless the port needs no probe. It returns false once ctx ends.
func (r *Runner) sendFastSYN(ctx context.Context, sender *SYNSender, pace *pacer, dst [4]byte, srcSum uint32, ip string, p *port.Port) bool {
	if r.skipPort(ip, p) {
		return true
	}
	if !pace.wait(ctx) {
		return false
	}
	if err := sender.send(dst, srcSum, uint16(p.Port)); err != nil {
		if isCongestion(err) {
			pace.onCongestion()
		}
		gologger.Debug().Msgf("fast send error %s:%d: %s\n", ip, p.Port, err)
		// The probe was consumed but never sent, so this host's coverage is
		// unknown: -port-state must not call the port filtered. The record is only
		// worth keeping when the flag can use it.
		r.recordUnknownCoverage(ip)
	}
	return true
}

// skipHost reports whether ip gets no more probes: it is excluded, or it has
// reached -port-threshold. A host that reaches the threshold is logged and
// marked skipped here, so later calls stop at HasSkipped.
func (r *Runner) skipHost(ip string) bool {
	if r.isExcluded(ip) || r.scanner.ScanResults.HasSkipped(ip) {
		return true
	}
	if r.options.PortThreshold > 0 && r.scanner.ScanResults.GetPortCount(ip) >= r.options.PortThreshold {
		hosts, _ := r.scanner.IPRanger.GetHostsByIP(ip)
		gologger.Info().Msgf("Skipping %s %v, Threshold reached \n", ip, hosts)
		r.scanner.ScanResults.AddSkipped(ip)
		return true
	}
	return false
}

// skipPort reports whether p on ip needs no probe: it is already open, or
// -exclude-cdn limits a CDN host to web ports.
func (r *Runner) skipPort(ip string, p *port.Port) bool {
	if r.scanner.ScanResults.IPHasPort(ip, p) {
		return true
	}
	if !r.canIScanIfCDN(ip, p) {
		gologger.Debug().Msgf("Skipping cdn target: %s:%d\n", ip, p.Port)
		return true
	}
	return false
}

// check if an ip can be scanned in case CDN/WAF exclusions are enabled
func (r *Runner) canIScanIfCDN(host string, port *port.Port) bool {
	// if CDN ips are not excluded all scans are allowed
	if !r.options.ExcludeCDN {
		return true
	}

	// if exclusion is enabled, but the ip is not part of the CDN/WAF ips range we can scan
	if ok, _, err := r.scanner.CdnCheck(host); err == nil && !ok {
		return true
	}

	// If the cdn is part of the CDN ips range - only ports 80 and 443 are allowed
	return port.Port == 80 || port.Port == 443
}

func (r *Runner) handleHostPort(ctx context.Context, host, payload string, p *port.Port) {
	defer r.wgscan.Done()

	select {
	case <-ctx.Done():
		return
	default:
		if r.skipPort(host, p) {
			return
		}

		r.limiter.Take()
		open, err := r.scanner.ConnectPort(host, payload, p, r.options.GetTimeout())
		// A dial that failed on this machine never reached the target, so this host
		// was not probed: -port-state must not call it filtered. Without the flag
		// nothing reads the record, so it is not kept.
		if err != nil && scan.IsLocalDialFailure(err) {
			r.recordUnknownCoverage(host)
		}
		// Through a proxy, a refusal comes from the proxy itself, not the target.
		if r.options.PortState && r.options.Proxy == "" && p.Protocol == protocol.TCP && scan.IsRefused(err) {
			r.scanner.ScanResults.AddClosedPort(host, p)
		}
		if open && err == nil {
			r.nameResultPorts([]*port.Port{p})
			r.scanner.ScanResults.AddPort(host, p)
			// ignore OnReceive when verification is enabled
			if r.options.Verify {
				return
			}
			if r.scanner.OnReceive != nil {
				r.scanner.OnReceive(&result.HostResult{IP: host, Ports: []*port.Port{p}})
			}
		}
	}
}

func (r *Runner) handleHostDiscovery(host string) {
	r.limiter.Take()
	// Pings
	// - Icmp Echo Request
	if r.options.IcmpEchoRequestProbe {
		r.scanner.EnqueueICMP(host, scan.IcmpEchoRequest)
	}
	// - Icmp Timestamp Request
	if r.options.IcmpTimestampRequestProbe {
		r.scanner.EnqueueICMP(host, scan.IcmpTimestampRequest)
	}
	// - Icmp Netmask Request
	if r.options.IcmpAddressMaskRequestProbe {
		r.scanner.EnqueueICMP(host, scan.IcmpAddressMaskRequest)
	}
	// ARP scan
	if r.options.ArpPing {
		r.scanner.EnqueueEthernet(host, scan.Arp)
	}
	// Syn Probes
	if len(r.options.TcpSynPingProbes) > 0 {
		ports, _ := parsePortsSlice(r.options.TcpSynPingProbes)
		r.scanner.EnqueueTCP(host, scan.Syn, ports...)
	}
	// Ack Probes
	if len(r.options.TcpAckPingProbes) > 0 {
		ports, _ := parsePortsSlice(r.options.TcpAckPingProbes)
		r.scanner.EnqueueTCP(host, scan.Ack, ports...)
	}
	// IPv6-ND (for now we broadcast ICMPv6 to ff02::1)
	if r.options.IPv6NeighborDiscoveryPing {
		r.scanner.EnqueueICMP("ff02::1", scan.Ndp)
	}
}

// vendorFromMAC resolves the hardware vendor for a MAC address using the
// embedded IEEE OUI registry (pkg/macvendor). Returns an empty string when
// the address is empty or the OUI prefix is unknown.
func vendorFromMAC(mac string) string {
	if mac == "" {
		return ""
	}
	return macvendor.Lookup(mac)
}

// calculateDeadHosts re-streams the discovery targets and records the ones that
// never responded as dead hosts. It must be called after host discovery has
// settled (i.e. post warm-up) so that late responses are accounted for.
// Re-streaming the CIDRs keeps memory bounded by the responsive host set
// instead of the full probed range, which matters for large inputs (a /8 would
// otherwise materialize ~16M entries just to compute the diff).
func (r *Runner) calculateDeadHosts(targets4, targets6 []*net.IPNet) {
	alive := make(map[string]struct{})
	for ip := range r.scanner.HostDiscoveryResults.GetIPs() {
		alive[ip] = struct{}{}
	}

	var total int
	checkCidr := func(cidr *net.IPNet) {
		ipStream, _ := mapcidr.IPAddressesAsStream(cidr.String())
		for ip := range ipStream {
			if r.isExcluded(ip) {
				continue
			}
			total++
			if _, ok := alive[ip]; !ok {
				r.scanner.HostDiscoveryResults.AddDeadHost(ip)
			}
		}
	}

	for _, cidr := range targets4 {
		checkCidr(cidr)
	}
	for _, cidr := range targets6 {
		checkCidr(cidr)
	}

	if deadCount := len(r.scanner.HostDiscoveryResults.GetDeadHosts()); deadCount > 0 {
		gologger.Info().Msgf("%d of %d discovery targets did not respond\n", deadCount, total)
	}
}

func (r *Runner) SetSourceIP(sourceIP string) error {
	ip := net.ParseIP(sourceIP)
	if ip == nil {
		return errors.New("invalid source ip")
	}

	switch {
	case iputil.IsIPv4(sourceIP):
		r.scanner.ListenHandler.SourceIp4 = ip
	case iputil.IsIPv6(sourceIP):
		r.scanner.ListenHandler.SourceIP6 = ip
	default:
		return errors.New("invalid ip type")
	}

	// Bind the raw transport sockets to the source so the kernel actually emits
	// packets with it; otherwise the fast/raw send path lets the kernel choose
	// the source by route and the flag is silently ignored. A non-owned source
	// (e.g. spoofing) leaves SourceBound4/SourceBound6 false and falls back to the L2 path.
	r.scanner.ListenHandler.BindSourceIP(r.scanner.ListenHandler.SourceIp4, r.scanner.ListenHandler.SourceIP6)

	return nil
}

func (r *Runner) SetSourcePort(sourcePort string) error {
	isValidPort := iputil.IsPort(sourcePort)
	if !isValidPort {
		return errors.New("invalid source port")
	}

	port, err := strconv.Atoi(sourcePort)
	if err != nil {
		return err
	}

	r.scanner.ListenHandler.Port = port

	return nil
}

func (r *Runner) SetInterface(interfaceName string) error {
	networkInterface, err := net.InterfaceByName(r.options.Interface)
	if err != nil {
		return err
	}

	r.scanner.NetworkInterface = networkInterface
	r.scanner.ListenHandler.SourceHW = networkInterface.HardwareAddr
	return nil
}

// initServiceDetection starts the TCP fingerprint pipeline when -sV is enabled.
func (r *Runner) initServiceDetection(parentCtx context.Context) {
	if !r.options.ServiceVersion {
		return
	}

	probeFile := r.options.ServiceProbesFile
	if probeFile == "" {
		probeFile = fingerprint.LocateNmapProbes()
	}
	if probeFile == "" {
		gologger.Warning().Msgf("could not find nmap-service-probes, skipping -sV. Install nmap or specify the path with --sV-probes")
		r.options.ServiceVersion = false
		scan.EnableTLSDetection = false
		return
	}

	db, err := r.loadProbeDB(probeFile)
	if err != nil {
		gologger.Warning().Msgf("could not load service probes from %s, skipping -sV", probeFile)
		r.options.ServiceVersion = false
		scan.EnableTLSDetection = false
		return
	}

	var opts []fingerprint.Option
	opts = append(opts, fingerprint.WithWorkers(r.options.ServiceVersionWorkers))
	opts = append(opts, fingerprint.WithTimeout(r.options.ServiceVersionTimeout))
	opts = append(opts, fingerprint.WithFastMode(r.options.ServiceVersionFast))
	opts = append(opts, fingerprint.WithRPCPrograms(loadRPCPrograms(probeFile)))

	if r.options.Proxy != "" {
		dialer, err := newSOCKS5ProxyDialer(r.options.Proxy, r.options.ProxyAuth, &net.Dialer{Timeout: r.options.ServiceVersionTimeout})
		if err != nil {
			gologger.Warning().Msgf("Could not create proxy dialer for service version detection: %s\n", err)
			opts = append(opts, fingerprint.WithDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
				return nil, fmt.Errorf("proxy dialer unavailable: %w", err)
			}))
		} else {
			opts = append(opts, fingerprint.WithDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
				if cd, ok := dialer.(proxy.ContextDialer); ok {
					return cd.DialContext(ctx, network, address)
				}
				return dialer.Dial(network, address)
			}))
		}
	}

	engine := fingerprint.New(db, opts...)

	ctx, cancel := context.WithCancel(parentCtx)
	r.fpCancel = cancel
	r.fpTargetCh = make(chan fingerprint.Target, 1000)
	r.fpQueue = newFpQueue()
	r.fpDone = make(chan struct{})
	r.fpServices = make(map[string]*port.Service)
	r.fpHosts = make(map[string]*result.HostResult)
	r.fpOutput = !r.options.Verify && r.options.NmapCLI == "" && !r.options.OnlyHostDiscovery && r.options.OnReceive == nil
	r.fpFileStarted = false
	r.fpEmitted = make(map[string]struct{})
	r.fpFileEmitted = make(map[string]struct{})
	r.fpMACs = make(map[string]string)
	r.fpCSVFileHeader = true
	r.fpCSVStdoutHeader = true
	r.fpOutputOnce = sync.Once{}

	resultCh := engine.FingerprintStream(ctx, r.fpTargetCh)

	// Forward queued targets into the engine. The bounded queue absorbs bursts
	// from fast discovery (with backpressure at capacity); this goroutine blocks
	// on the engine channel instead of dropping, and closes fpTargetCh once the
	// queue is closed and drained. It captures the queue and channel as locals so
	// waitServiceDetection can clear the Runner fields without racing this loop.
	q := r.fpQueue
	ch := r.fpTargetCh
	go func() {
		for {
			t, ok := q.pop()
			if !ok {
				close(ch)
				return
			}
			// The engine stops draining ch once ctx is cancelled; select on
			// ctx.Done() so a full channel can't block this forwarder forever
			// (leaking the goroutine and its retained target backlog).
			select {
			case ch <- t:
			case <-ctx.Done():
				close(ch)
				return
			}
		}
	}()

	gologger.Info().Msgf("Fingerprinting open port(s) with %d workers", r.options.ServiceVersionWorkers)

	go r.consumeServiceResults(resultCh)
}

// consumeServiceResults records matches and writes completed endpoints in order.
func (r *Runner) consumeServiceResults(resultCh <-chan fingerprint.StreamResult) {
	defer close(r.fpDone)
	for sr := range resultCh {
		key := net.JoinHostPort(sr.IP, strconv.Itoa(sr.Port))
		r.fpMu.Lock()
		if sr.Service != nil {
			r.fpServices[key] = sr.Service
		}
		hr := r.fpHosts[key]
		delete(r.fpHosts, key)
		r.fpMu.Unlock()
		if r.fpOutput && hr != nil {
			if sr.Service != nil {
				hr.Ports[0].Service = sr.Service
			}
			r.writeOutput(nil, hr)
		}
		if sr.Service == nil {
			continue
		}
		gologger.Verbose().Msgf("Identified %s on %s:%d (%s %s)", sr.Service.Name, sr.IP, sr.Port, sr.Service.Product, sr.Service.Version)
	}
}

// waitServiceDetection drains fingerprints and merges TCP services once, even
// when enumeration and the signal handler request finalization concurrently.
func (r *Runner) waitServiceDetection(scanResults *result.Result) {
	r.fpWaitMu.Lock()
	defer r.fpWaitMu.Unlock()

	// Swap out the queue under the lock so a concurrent onReceive either sees a
	// live queue or nil, never a half-cleared pointer. The forwarder holds its own
	// captured reference, so it keeps draining after this.
	r.fpMu.Lock()
	q := r.fpQueue
	r.fpQueue = nil
	r.fpMu.Unlock()
	if q == nil {
		return
	}
	// Close the queue (the forwarder drains the remaining targets and then closes
	// fpTargetCh, which ends the engine). Only clear fpTargetCh after fpDone so the
	// forwarder has finished and a reused Runner (SDK) can start a fresh cycle.
	q.close()
	<-r.fpDone
	r.fpTargetCh = nil

	if scanResults != nil {
		for hostResult := range scanResults.GetIPsPorts() {
			for _, p := range hostResult.Ports {
				if p.Protocol != protocol.TCP {
					continue
				}
				key := net.JoinHostPort(hostResult.IP, strconv.Itoa(p.Port))
				if svc, ok := r.fpServices[key]; ok {
					p.Service = svc
					scanResults.UpdatePortService(hostResult.IP, p)
				}
			}
		}
	}

	if r.fpCancel != nil {
		r.fpCancel()
	}
}

// handleOutput waits for completed fingerprints and finalizes streamed output once.
func (r *Runner) handleOutput(scanResults *result.Result) {
	r.waitServiceDetection(scanResults)
	if r.fpOutput {
		r.fpOutputOnce.Do(func() { r.writeOutput(scanResults, nil) })
		return
	}
	r.writeOutput(scanResults, nil)
}

// recordOutputError keeps the first failure to create the requested output, so
// the run can report it once at its end instead of only logging it.
func (r *Runner) recordOutputError(err error) {
	r.outputErrMu.Lock()
	defer r.outputErrMu.Unlock()
	if r.outputErr.Load() == nil {
		r.outputErr.Store(err)
	}
}

// OutputError returns the first failure to create or write an output file (-o,
// -oX, -oG) or its folder, or nil when the run wrote everything it was asked
// to. The scan does not stop for it: under -oA the other writers can still
// succeed, and the ports it found are still worth printing.
func (r *Runner) OutputError() error {
	if err, ok := r.outputErr.Load().(error); ok {
		return err
	}
	return nil
}

// writeOutput shares formatting between completed endpoints and final results.
// Callers serialize incremental writes through the fingerprint result consumer.
func (r *Runner) writeOutput(scanResults *result.Result, completed *result.HostResult) {
	incremental := completed != nil
	if !incremental {
		r.nameStoredResults(scanResults)
	}
	if incremental && completed.MacAddress == "" {
		if ip := net.ParseIP(completed.IP); ip != nil && ip.IsPrivate() {
			mac, cached := r.fpMACs[completed.IP]
			if !cached {
				mac, _ = result.GetMacAddress(completed.IP)
				if r.fpMACs == nil {
					r.fpMACs = make(map[string]string)
				}
				r.fpMACs[completed.IP] = mac
			}
			completed.MacAddress = mac
		}
	}
	var (
		file   *os.File
		err    error
		output string
	)

	if !incremental && r.options.Verify {
		r.verifyReplay.Store(true)
		for hostResult := range scanResults.GetIPsPorts() {
			r.scanner.OnReceive(hostResult)
		}
		r.verifyReplay.Store(false)
	}

	// In case the user has given an output file, write all the found
	// ports to the output file.
	if r.options.Output != "" {
		output = r.options.Output

		// create path if not existing
		outputFolder := filepath.Dir(output)
		outputReady := true
		if !fileutil.FolderExists(outputFolder) {
			mkdirErr := os.MkdirAll(outputFolder, 0700)
			if mkdirErr != nil {
				gologger.Error().Msgf("Could not create output folder %s: %s\n", outputFolder, mkdirErr)
				r.recordOutputError(fmt.Errorf("could not create output folder %s: %w", outputFolder, mkdirErr))
				outputReady = false
			}
		}

		// A failure to create the primary output file must not abort the whole
		// function: under -oA the XML/greppable writers below can still succeed,
		// so leave file nil and fall through instead of returning.
		if outputReady {
			flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
			if r.fpOutput && r.fpFileStarted {
				flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
			}
			file, err = os.OpenFile(output, flags, 0666)
			if err != nil {
				gologger.Error().Msgf("Could not create file %s: %s\n", output, err)
				r.recordOutputError(fmt.Errorf("could not create output file %s: %w", output, err))
				file = nil
			} else {
				if r.fpOutput {
					r.fpFileStarted = true
				}
				defer func() {
					if err := file.Close(); err != nil {
						gologger.Error().Msgf("Could not close file %s: %s\n", output, err)
					}
				}()
			}
		}
	}
	csvFileHeaderEnabled := true
	// The stdout buffer and the file are written by independent CSV writers, so
	// they each need their own "header not yet written" flag; sharing one made the
	// file lose its header whenever the stdout buffer consumed it first.
	csvStdoutHeaderEnabled := true
	if r.fpOutput {
		csvFileHeaderEnabled = r.fpCSVFileHeader
		csvStdoutHeaderEnabled = r.fpCSVStdoutHeader
		defer func() {
			r.fpCSVFileHeader = csvFileHeaderEnabled
			r.fpCSVStdoutHeader = csvStdoutHeaderEnabled
		}()
	}
	hostPortPrinted := make(map[string]struct{})

	switch {
	case incremental || scanResults.HasIPsPorts():
		var hosts chan *result.HostResult
		if incremental {
			hosts = make(chan *result.HostResult, 1)
			hosts <- completed
			close(hosts)
		} else {
			hosts = scanResults.GetIPsPorts()
		}
		for hostResult := range hosts {
			dt, err := r.hostsForIP(hostResult.IP)
			if err != nil {
				continue
			}

			if !ipMatchesIpVersions(hostResult.IP, r.options.IPVersion...) {
				continue
			}

			// recover hostnames from ip:port combination
			r.recoverHostnames(hostResult.IP, hostResult.Ports, dt)

			buffer := bytes.Buffer{}
			csvWriter := csv.NewWriter(&buffer)
			for _, host := range dt {
				buffer.Reset()
				if host == "ip" {
					host = hostResult.IP
				}
				isCDNIP, cdnName, _ := r.scanner.CdnCheck(hostResult.IP)

				ports := hostResult.Ports
				filePorts := hostResult.Ports
				endpointKey := func(p *port.Port) string { return host + "/" + hostResult.IP + "/" + p.StringWithDetails() }
				if r.fpOutput {
					filePorts = make([]*port.Port, 0, len(hostResult.Ports))
					for _, p := range hostResult.Ports {
						if _, seen := r.fpFileEmitted[endpointKey(p)]; !seen {
							filePorts = append(filePorts, p)
						}
					}
					ports = make([]*port.Port, 0, len(hostResult.Ports))
					for _, p := range hostResult.Ports {
						key := endpointKey(p)
						if _, seen := r.fpEmitted[key]; seen {
							continue
						}
						ports = append(ports, p)
						if incremental {
							if r.fpEmitted == nil {
								r.fpEmitted = make(map[string]struct{})
							}
							r.fpEmitted[key] = struct{}{}
						}
					}
				}
				// Print enriched plain text for -sV mode (before summary)
				if r.options.ServiceVersion && !r.options.JSON && !r.options.CSV && !r.options.DisableStdout {
					for _, p := range ports {
						hostPort := net.JoinHostPort(host, strconv.Itoa(p.Port))
						if _, seen := hostPortPrinted[hostPort]; seen {
							continue
						}
						hostPortPrinted[hostPort] = struct{}{}
						line := hostPort
						if serviceInfo := formatServiceInfo(p.Service); serviceInfo != "" {
							line += " [" + serviceInfo + "]"
						}
						if r.options.OutputCDN && isCDNIP {
							line += " [" + cdnName + "]"
						}
						gologger.Silent().Msgf("%s\n", line)
					}
				}

				serviceCount := 0
				for _, p := range hostResult.Ports {
					if p.Service != nil && p.Service.Name != "" {
						serviceCount++
					}
				}
				if incremental {
					// Per-host summaries are emitted after enumeration.
				} else if serviceCount > 0 {
					gologger.Info().Msgf("Found %d ports %d services on host %s (%s)\n", len(hostResult.Ports), serviceCount, host, hostResult.IP)
				} else {
					gologger.Info().Msgf("Found %d ports on host %s (%s)\n", len(hostResult.Ports), host, hostResult.IP)
				}

				// console output
				if r.options.JSON || r.options.CSV {
					for _, p := range ports {
						data := &Result{IP: hostResult.IP, TimeStamp: time.Now().UTC(), MacAddress: hostResult.MacAddress, MacVendor: vendorFromMAC(hostResult.MacAddress)}
						if r.options.OutputCDN {
							data.IsCDNIP = isCDNIP
							data.CDNName = cdnName
						}
						if host != hostResult.IP {
							data.Host = host
						}
						data.Port = p.Port
						data.Protocol = p.Protocol.String()
						//nolint
						data.TLS = p.TLS

						copyServiceFields(data, p.Service)
						data.setOS(hostResult.OS)
						if r.options.JSON {
							b, err := data.JSON(r.options.ExcludeOutputFields)
							if err != nil {
								continue
							}
							_, _ = fmt.Fprintf(&buffer, "%s\n", b)
						} else if r.options.CSV {
							if csvStdoutHeaderEnabled {
								_ = writeCSVHeaders(data, csvWriter, r.options.ExcludeOutputFields)
								csvStdoutHeaderEnabled = false
							}
							_ = writeCSVRow(data, csvWriter, r.options.ExcludeOutputFields)
						}
					}
				}

				if len(ports) > 0 && !r.options.DisableStdout && r.finalJSONCSVToStdout() {
					if r.options.JSON {
						gologger.Silent().Msgf("%s", buffer.String())
					} else if r.options.CSV {
						csvWriter.Flush()
						gologger.Silent().Msgf("%s", buffer.String())
					}
				}

				// file output
				if file != nil && len(filePorts) > 0 {
					if r.options.JSON {
						err = writeJSONOutputWithOS(host, hostResult.IP, hostResult.MacAddress, hostResult.OS, filePorts, r.options.OutputCDN, isCDNIP, cdnName, r.options.ExcludeOutputFields, file)
					} else if r.options.CSV {
						err = writeCsvOutputWithOS(host, hostResult.IP, hostResult.MacAddress, hostResult.OS, filePorts, r.options.OutputCDN, isCDNIP, cdnName, csvFileHeaderEnabled, r.options.ExcludeOutputFields, file)
						// Flip immediately after the first CSV write: multiple
						// hostnames for one IP would otherwise each re-emit the header.
						csvFileHeaderEnabled = false
					} else {
						err = WriteHostOutput(host, filePorts, r.options.OutputCDN, cdnName, file)
					}
					if err == nil && incremental {
						if r.fpFileEmitted == nil {
							r.fpFileEmitted = make(map[string]struct{})
						}
						for _, p := range filePorts {
							r.fpFileEmitted[endpointKey(p)] = struct{}{}
						}
					}
					if err != nil {
						gologger.Error().Msgf("Could not write results to file %s for %s: %s\n", output, host, err)
						r.recordOutputError(fmt.Errorf("could not write results to file %s: %w", output, err))
					}
				}

				if !incremental && r.options.OnResult != nil {
					r.options.OnResult(&result.HostResult{
						Host:       host,
						IP:         hostResult.IP,
						Ports:      hostResult.Ports,
						Confidence: hostResult.Confidence,
						OS:         hostResult.OS,
					})
				}
			}
		}
	case scanResults.HasIPS():
		for hostIP := range scanResults.GetIPs() {
			dt, err := r.hostsForIP(hostIP)
			if err != nil {
				continue
			}
			if !ipMatchesIpVersions(hostIP, r.options.IPVersion...) {
				continue
			}

			buffer := bytes.Buffer{}
			writer := csv.NewWriter(&buffer)
			for _, host := range dt {
				buffer.Reset()
				if host == "ip" {
					host = hostIP
				}
				isCDNIP, cdnName, _ := r.scanner.CdnCheck(hostIP)
				gologger.Info().Msgf("Found alive host %s (%s)\n", host, hostIP)
				// console output
				// prefer the MAC captured during discovery (e.g. from an ARP
				// reply); fall back to the local ARP table for private IPs.
				macAddress := r.scanner.HostDiscoveryResults.GetMACAddress(hostIP)
				if macAddress == "" {
					if parsedIP := net.ParseIP(hostIP); parsedIP != nil && parsedIP.IsPrivate() {
						if mac, err := result.GetMacAddress(hostIP); err == nil {
							macAddress = mac
						}
					}
				}
				macVendor := vendorFromMAC(macAddress)
				if r.options.JSON || r.options.CSV {
					data := &Result{IP: hostIP, TimeStamp: time.Now().UTC(), MacAddress: macAddress, MacVendor: macVendor}
					if r.options.OutputCDN {
						data.IsCDNIP = isCDNIP
						data.CDNName = cdnName
					}
					if host != hostIP {
						data.Host = host
					}
					if r.options.JSON {
						b, err := data.JSON(r.options.ExcludeOutputFields)
						if err != nil {
							continue
						}
						_, _ = fmt.Fprintf(&buffer, "%s\n", b)
						if !r.options.DisableStdout {
							gologger.Silent().Msgf("%s", buffer.String())
						}
					} else {
						if csvStdoutHeaderEnabled {
							_ = writeCSVHeaders(data, writer, r.options.ExcludeOutputFields)
							csvStdoutHeaderEnabled = false
						}
						_ = writeCSVRow(data, writer, r.options.ExcludeOutputFields)
						writer.Flush()
						if !r.options.DisableStdout {
							gologger.Silent().Msgf("%s", buffer.String())
						}
					}
				} else if !r.options.DisableStdout {
					if r.options.OutputCDN && isCDNIP {
						gologger.Silent().Msgf("%s [%s]\n", host, cdnName)
					} else {
						gologger.Silent().Msgf("%s\n", host)
					}
				}
				// file output
				if file != nil {
					if r.options.JSON {
						err = WriteJSONOutputWithMac(host, hostIP, macAddress, nil, r.options.OutputCDN, isCDNIP, cdnName, r.options.ExcludeOutputFields, file)
					} else if r.options.CSV {
						err = WriteCsvOutputWithMac(host, hostIP, macAddress, nil, r.options.OutputCDN, isCDNIP, cdnName, csvFileHeaderEnabled, r.options.ExcludeOutputFields, file)
						csvFileHeaderEnabled = false
					} else {
						err = WriteHostOutput(host, nil, r.options.OutputCDN, cdnName, file)
					}
					if err != nil {
						gologger.Error().Msgf("Could not write results to file %s for %s: %s\n", output, host, err)
						r.recordOutputError(fmt.Errorf("could not write results to file %s: %w", output, err))
					}
				}

				if !incremental && r.options.OnResult != nil {
					r.options.OnResult(&result.HostResult{Host: host, IP: hostIP})
				}
			}
			csvFileHeaderEnabled = false
		}
	}

	if incremental {
		return
	}
	r.outputDeadHosts(file, &csvStdoutHeaderEnabled, &csvFileHeaderEnabled)
	r.outputPortStates(r.portStates(scanResults), file, &csvStdoutHeaderEnabled, &csvFileHeaderEnabled)

	r.writeNmapFormats(scanResults)
}

// outputDeadHosts reports the hosts that were probed during host discovery but
// never responded, when -show-dead is enabled. Dead hosts are only ever
// recorded in the discovery result set, so this is a no-op for plain port
// scans. In plain-text mode it logs an informational line only (keeping the
// machine-readable stdout/file streams limited to alive hosts); JSON and CSV
// modes emit a dedicated record flagged with is_dead_host.
func (r *Runner) outputDeadHosts(file *os.File, csvStdoutHeaderEnabled, csvFileHeaderEnabled *bool) {
	if !r.options.ShowDeadHosts || !r.scanner.HostDiscoveryResults.HasDeadHosts() {
		return
	}

	for _, deadIP := range r.scanner.HostDiscoveryResults.GetDeadHosts() {
		if !ipMatchesIpVersions(deadIP, r.options.IPVersion...) {
			continue
		}

		hosts, _ := r.hostsForIP(deadIP)
		if len(hosts) == 0 {
			hosts = []string{deadIP}
		}

		for _, host := range hosts {
			if host == "ip" {
				host = deadIP
			}
			gologger.Info().Msgf("Found dead host %s (%s)\n", host, deadIP)

			if !r.options.JSON && !r.options.CSV {
				continue
			}

			data := &Result{IP: deadIP, TimeStamp: time.Now().UTC(), IsDeadHost: true}
			if host != deadIP {
				data.Host = host
			}

			var stdoutBuffer, fileBuffer bytes.Buffer
			if r.options.JSON {
				b, err := data.JSON(r.options.ExcludeOutputFields)
				if err != nil {
					continue
				}
				_, _ = fmt.Fprintf(&stdoutBuffer, "%s\n", b)
				fileBuffer = stdoutBuffer
			} else {
				stdoutWriter := csv.NewWriter(&stdoutBuffer)
				if *csvStdoutHeaderEnabled {
					_ = writeCSVHeaders(data, stdoutWriter, r.options.ExcludeOutputFields)
					*csvStdoutHeaderEnabled = false
				}
				_ = writeCSVRow(data, stdoutWriter, r.options.ExcludeOutputFields)
				stdoutWriter.Flush()

				fileWriter := csv.NewWriter(&fileBuffer)
				if *csvFileHeaderEnabled {
					_ = writeCSVHeaders(data, fileWriter, r.options.ExcludeOutputFields)
					*csvFileHeaderEnabled = false
				}
				_ = writeCSVRow(data, fileWriter, r.options.ExcludeOutputFields)
				fileWriter.Flush()
			}

			if !r.options.DisableStdout {
				gologger.Silent().Msgf("%s", stdoutBuffer.String())
			}
			if file != nil {
				if _, err := file.WriteString(fileBuffer.String()); err != nil {
					gologger.Error().Msgf("Could not write dead host %s to file: %s\n", deadIP, err)
				}
			}
		}
	}
}

func ipMatchesIpVersions(ip string, ipVersions ...string) bool {
	for _, ipVersion := range ipVersions {
		if ipVersion == scan.IPv4 && iputil.IsIPv4(ip) {
			return true
		}
		if ipVersion == scan.IPv6 && iputil.IsIPv6(ip) {
			return true
		}
	}
	return false
}

// newSOCKS5ProxyDialer builds a SOCKS5 dialer from -proxy and -proxy-auth
// using scan.ProxyAddress so -sV accepts the same proxy address and credential
// forms as the port scanner (including bare service-name ports such as
// "127.0.0.1:socks").
func newSOCKS5ProxyDialer(proxyValue, proxyAuth string, forward proxy.Dialer) (proxy.Dialer, error) {
	addr, auth := scan.ProxyAddress(strings.TrimSpace(proxyValue))
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" || portStr == "" {
		return nil, errors.New("invalid proxy address: expected host:port")
	}
	if user, pass, ok := strings.Cut(proxyAuth, ":"); ok {
		auth = &proxy.Auth{User: user, Password: pass}
	}
	return proxy.SOCKS5("tcp", addr, auth, forward)
}
