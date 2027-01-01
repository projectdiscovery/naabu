package runner

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	iputil "github.com/projectdiscovery/utils/ip"
	readerutil "github.com/projectdiscovery/utils/reader"
	"github.com/remeh/sizedwaitgroup"
)

func (r *Runner) Load() error {
	r.scanner.ListenHandler.Phase.Set(scan.Init)

	// Stream mode reads the sources directly: buffering them into a file first
	// would hold every target until stdin hits EOF.
	if r.options.Stream {
		defer close(r.streamChannel)
		input, closeInput, err := r.targetSources()
		if err != nil {
			return err
		}
		defer closeInput()
		if err := r.addTargets(input); err != nil {
			gologger.Warning().Msgf("%s\n", err)
		}
		return nil
	}

	// merge all target sources into a file
	targetfile, err := r.mergeToFile()
	if err != nil {
		return err
	}
	r.targetsFile = targetfile

	// pre-process all targets (resolves all non fqdn targets to ip address)
	err = r.PreProcessTargets()
	if err != nil {
		gologger.Warning().Msgf("%s\n", err)
	}

	return nil
}

// targetSources joins every target source in order: -host, -list, then stdin.
func (r *Runner) targetSources() (io.Reader, func(), error) {
	var readers []io.Reader
	closeInput := func() {}
	if len(r.options.Host) > 0 {
		readers = append(readers, strings.NewReader(strings.Join(r.options.Host, "\n")+"\n"))
	}
	if r.options.HostsFile != "" {
		f, err := os.Open(r.options.HostsFile)
		if err != nil {
			return nil, nil, err
		}
		closeInput = func() {
			if err := f.Close(); err != nil {
				gologger.Error().Msgf("Could not close file %s: %s\n", r.options.HostsFile, err)
			}
		}
		readers = append(readers, f)
	}
	if r.options.Stdin {
		readers = append(readers, readerutil.TimeoutReader{Reader: os.Stdin, Timeout: r.options.InputReadTimeout})
	}
	return io.MultiReader(readers...), closeInput, nil
}

func (r *Runner) mergeToFile() (string, error) {
	// merge all targets in a unique file
	tempInput, err := os.CreateTemp("", "stdin-input-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err := tempInput.Close(); err != nil {
			gologger.Error().Msgf("Could not close temp input: %s\n", err)
		}
	}()

	input, closeInput, err := r.targetSources()
	if err != nil {
		return "", err
	}
	defer closeInput()
	if _, err := io.Copy(tempInput, input); err != nil {
		return "", err
	}
	return tempInput.Name(), nil
}

func (r *Runner) PreProcessTargets() error {
	if r.options.Stream {
		defer close(r.streamChannel)
	}
	f, err := os.Open(r.targetsFile)
	if err != nil {
		return err
	}
	defer func() {
		if err := f.Close(); err != nil {
			gologger.Error().Msgf("Could not close file %s: %s\n", r.targetsFile, err)
		}
	}()
	return r.addTargets(f)
}

// addTargets adds each line of input as a target, resolving them concurrently.
func (r *Runner) addTargets(input io.Reader) error {
	wg := sizedwaitgroup.New(r.options.Threads)
	s := bufio.NewScanner(input)
	for s.Scan() {
		wg.Add()
		go func(target string) {
			defer wg.Done()
			if err := r.AddTarget(target); err != nil {
				gologger.Warning().Msgf("%s\n", err)
			}
		}(s.Text())
	}
	wg.Wait()
	return s.Err()
}

func (r *Runner) AddTarget(target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	// URLs are resolved as hosts, never expanded as ASNs: a URL host that
	// happens to look like "AS15169" must not trigger a full ASN expansion.
	isURL := strings.Contains(target, "://")
	target = normalizeTarget(target)
	if !isURL && asn.IsASN(target) {
		// Get CIDRs for ASN
		cidrs, err := cidrsForASN(target)
		if err != nil {
			return err
		}
		for _, cidr := range cidrs {
			if !r.addCIDR(cidr) {
				gologger.Warning().Msgf("Skipping host %s as it was excluded\n", cidr)
			}
		}
		return nil
	}
	if iputil.IsCIDR(target) {
		_, network, _ := net.ParseCIDR(target)
		if !r.addCIDR(network) {
			gologger.Warning().Msgf("Skipping host %s as it was excluded\n", target)
		}
		return nil
	}
	if iputil.IsIP(target) && !r.scanner.IPRanger.Contains(target) {
		ip := net.ParseIP(target)
		// convert ip4 expressed as ip6 back to ip4
		if ip.To4() != nil {
			target = ip.To4().String()
		}
		if !r.scanner.IPRanger.Np.ValidateAddress(target) {
			gologger.Warning().Msgf("Skipping host %s as it was excluded\n", target)
			return nil
		}
		if r.options.Stream {
			r.streamChannel <- Target{Cidr: iputil.ToCidr(target).String()}
		} else {
			metadata := "ip"
			if r.options.ReversePTR {
				names, err := iputil.ToFQDN(target)
				if err != nil {
					gologger.Debug().Msgf("reverse ptr failed for %s: %s\n", target, err)
				} else {
					metadata = strings.Trim(names[0], ".")
					// a resolved PTR name means output must consult the
					// IP->hostname store, so the no-store fast path is off.
					r.hasHostnames.Store(true)
				}
			}
			err := r.scanner.IPRanger.AddHostWithMetadata(target, metadata)
			if err != nil {
				gologger.Warning().Msgf("%s\n", err)
			}
		}
		return nil
	}

	host, port, hasPort := getPort(target)

	// Passive mode looks up the host, not the input port, and filters the
	// results by the excluded ports itself.
	isPassive := r.options.Stream && r.options.Passive
	if hasPort && !r.options.hasPortList() && !isPassive && r.isPortExcluded(port) {
		gologger.Warning().Msgf("Skipping target %s as port %s was excluded\n", target, port)
		return nil
	}

	// A non-IP host means real hostname output mapping is required, so the
	// output path must consult the IP->hostname store. Pure IP/CIDR/ASN scans
	// never reach here and keep the flag false, enabling the no-store fast path.
	if !iputil.IsIP(host) {
		r.hasHostnames.Store(true)
	}

	targetToResolve := target
	if hasPort {
		targetToResolve = host
	}
	ips, err := r.resolveFQDN(targetToResolve)
	if err != nil {
		return err
	}

	for _, ip := range ips {
		if r.options.Stream {
			if hasPort {
				// With a port list, active streaming must not scan the input port.
				if r.options.Passive || !r.options.hasPortList() {
					r.streamChannel <- Target{Ip: ip, Port: port}
				}
				if r.options.hasPortList() {
					// Active streaming needs the /32 record so the configured
					// port list is scanned. In passive mode the ip:port record
					// already derives this /32, and emitting both issues two
					// Shodan lookups for the same IP.
					if !r.options.Passive {
						r.streamChannel <- Target{Cidr: iputil.ToCidr(ip).String()}
					}
					if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, ""), host); err != nil {
						gologger.Warning().Msgf("%s\n", err)
					}
				} else if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, port), target); err != nil {
					// keep the hostname reachable for the ip:port target so
					// output does not fall back to the bare IP
					gologger.Warning().Msgf("%s\n", err)
				}
				if r.options.Passive && !r.options.hasPortList() {
					// Passive results surface on whatever ports Shodan reports,
					// not necessarily the input port, so also register the bare
					// IP; recoverHostnames falls back to it when no ip:port key
					// matches. (The configured-ports branch above already
					// registers the bare IP.)
					if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, ""), host); err != nil {
						gologger.Warning().Msgf("%s\n", err)
					}
				}
			} else {
				r.streamChannel <- Target{Cidr: iputil.ToCidr(ip).String()}
				if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, port), target); err != nil {
					gologger.Warning().Msgf("%s\n", err)
				}
			}
		} else if hasPort {
			if r.options.hasPortList() {
				// The configured port list is scanned, not the input port, so
				// store the bare host instead of labeling every scanned port
				// with the input's port.
				if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, ""), host); err != nil {
					gologger.Warning().Msgf("%s\n", err)
				}
			} else {
				if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, port), target); err != nil {
					gologger.Warning().Msgf("%s\n", err)
				}
			}
		} else if err := r.scanner.IPRanger.AddHostWithMetadata(ip, target); err != nil {
			gologger.Warning().Msgf("%s\n", err)
		}
	}

	return nil
}

// isPortExcluded reports whether the exclusions cover the port of a host:port
// target, which is always scanned over TCP.
func (r *Runner) isPortExcluded(targetPort string) bool {
	number, err := strconv.Atoi(targetPort)
	if err != nil {
		return false
	}
	_, excluded := r.excludedTCPPorts[number]
	return excluded
}

// addCIDR adds the parts of network that are not excluded and reports whether
// any part was left. Excluded addresses inside a part are skipped at scan time
// (isExcluded), so a CIDR is split only where the ranger would reject it.
func (r *Runner) addCIDR(network *net.IPNet) bool {
	cidr, err := netip.ParsePrefix(network.String())
	if err != nil {
		r.queueCIDR(network.String())
		return true
	}
	return r.addPrefix(cidr)
}

// addPrefix adds cidr unless the exclusions cover it, and splits it while the
// ranger rejects it. The network policy reads an IPv4 CIDR as a URL and checks
// only the address it starts with, so an IPv4 CIDR whose first address is
// excluded would be dropped whole. The policy accepts every IPv6 CIDR.
func (r *Runner) addPrefix(cidr netip.Prefix) bool {
	if excluded := r.scanner.IPRanger.Np.DenyRanger; excluded != nil && excluded.OverlapsPrefix(cidr) {
		if r.coveredByExclusions(cidr) {
			return false
		}
		// a single address that overlaps the exclusions is covered by them,
		// so the split always stops before the last bit
		if !r.scanner.IPRanger.IsValid(cidr.String()) {
			lower, upper := splitPrefix(cidr)
			addedLower := r.addPrefix(lower)
			addedUpper := r.addPrefix(upper)
			return addedLower || addedUpper
		}
	}
	r.queueCIDR(cidr.String())
	return true
}

// coveredByExclusions reports whether the exclusions cover every address of
// cidr, in one entry or several. It descends only into halves that overlap
// them.
func (r *Runner) coveredByExclusions(cidr netip.Prefix) bool {
	excluded := r.scanner.IPRanger.Np.DenyRanger
	if _, covered := excluded.LookupPrefix(cidr); covered {
		return true
	}
	if cidr.IsSingleIP() || !excluded.OverlapsPrefix(cidr) {
		return false
	}
	lower, upper := splitPrefix(cidr)
	return r.coveredByExclusions(lower) && r.coveredByExclusions(upper)
}

// queueCIDR streams cidr or adds it to the ranger as a single entry, as single
// ips would allocate more resources later.
func (r *Runner) queueCIDR(cidr string) {
	if r.options.Stream {
		r.streamChannel <- Target{Cidr: cidr}
	} else if err := r.scanner.IPRanger.AddHostWithMetadata(cidr, "cidr"); err != nil {
		gologger.Warning().Msgf("%s\n", err)
	}
}

// splitPrefix returns the two halves of a masked prefix.
func splitPrefix(cidr netip.Prefix) (lower, upper netip.Prefix) {
	bits := cidr.Bits() + 1
	addr := cidr.Addr().AsSlice()
	addr[cidr.Bits()/8] |= 0x80 >> (cidr.Bits() % 8)
	upperAddr, _ := netip.AddrFromSlice(addr)
	return netip.PrefixFrom(cidr.Addr(), bits), netip.PrefixFrom(upperAddr, bits)
}

func joinHostPort(host, port string) string {
	if port == "" {
		return host
	}

	return net.JoinHostPort(host, port)
}

func (r *Runner) resolveFQDN(target string) ([]string, error) {
	ipsV4, ipsV6, err := r.host2ips(target)
	if err != nil {
		return nil, err
	}

	var (
		initialHosts   []string
		initialHostsV6 []string
		hostIPS        []string
	)
	for _, ip := range ipsV4 {
		if !r.scanner.IPRanger.Np.ValidateAddress(ip) {
			gologger.Warning().Msgf("Skipping host %s as ip %s was excluded\n", target, ip)
			continue
		}

		initialHosts = append(initialHosts, ip)
	}
	for _, ip := range ipsV6 {
		if !r.scanner.IPRanger.Np.ValidateAddress(ip) {
			gologger.Warning().Msgf("Skipping host %s as ip %s was excluded\n", target, ip)
			continue
		}

		initialHostsV6 = append(initialHostsV6, ip)
	}
	if len(initialHosts) == 0 && len(initialHostsV6) == 0 {
		return []string{}, nil
	}

	// If the user has specified ping probes, perform ping on addresses
	if privileges.IsPrivileged && r.options.Ping && len(initialHosts) > 1 {
		// Scan the hosts found for ping probes
		pingResults, err := scan.PingHosts(initialHosts)
		if err != nil {
			gologger.Warning().Msgf("Could not perform ping scan on %s: %s\n", target, err)
			return []string{}, err
		}
		for _, result := range pingResults.Hosts {
			if result.Type == scan.HostActive {
				gologger.Debug().Msgf("Ping probe succeed for %s: latency=%s\n", result.Host, result.Latency)
			} else {
				gologger.Debug().Msgf("Ping probe failed for %s: error=%s\n", result.Host, result.Error)
			}
		}

		// Get the fastest host in the list of hosts
		fastestHost, err := pingResults.GetFastestHost()
		if err != nil {
			gologger.Warning().Msgf("No active host found for %s: %s\n", target, err)
			return []string{}, err
		}
		gologger.Info().Msgf("Fastest host found for target: %s (%s)\n", fastestHost.Host, fastestHost.Latency)
		hostIPS = append(hostIPS, fastestHost.Host)
	} else if r.options.ScanAllIPS {
		hostIPS = append(initialHosts, initialHostsV6...)
	} else {
		if len(initialHosts) > 0 {
			hostIPS = append(hostIPS, initialHosts[0])
		}
		if len(initialHostsV6) > 0 {
			hostIPS = append(hostIPS, initialHostsV6[0])
		}
	}

	for _, hostIP := range hostIPS {
		if r.scanner.IPRanger.Contains(hostIP) {
			gologger.Debug().Msgf("Using ip %s for host %s enumeration\n", hostIP, target)
		}
	}

	return hostIPS, nil
}
