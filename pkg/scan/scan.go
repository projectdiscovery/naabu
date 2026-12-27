package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/ipranger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/utils/limits"
	"github.com/projectdiscovery/networkpolicy"
	envutil "github.com/projectdiscovery/utils/env"
	netutil "github.com/projectdiscovery/utils/net"
	"golang.org/x/net/proxy"
)

// synDropped tells the handler's OnSynDrop hook about a raw SYN probe that was
// dropped before it left this machine (no route, no source address, no socket,
// or a failed send). Only SYN probes matter: they are the ones -port-state
// counts. The hook lives on the handler, so concurrent scans stay separate.
func synDropped(lh *ListenHandler, ip string, flag PkgFlag) {
	if flag != Syn || lh == nil || lh.OnSynDrop == nil {
		return
	}
	lh.OnSynDrop(ip)
}

// State determines the internal scan state
type State int

const (
	maxRetries     = 10
	sendDelayMsec  = 10
	chanSize       = 1000 //nolint
	packetSendSize = 2500 //nolint
	// snaplen only needs to cover ethernet + IPv6 + TCP/IP options; we read
	// transport headers, never payloads. On Linux the AF_PACKET ring sizes its
	// frame slots from snaplen, so a small value lets the capture buffer hold
	// far more packets and survive reply bursts from large port ranges.
	snaplen = 256 //nolint
	// pcapBufferSize is the kernel capture buffer per handle. The default is a
	// few MB; a SYN scan over thousands of ports triggers a burst of RST/SYN-ACK
	// replies, and an undersized buffer silently drops them. masscan/zmap use
	// large buffers for the same reason.
	pcapBufferSize = 16 * 1024 * 1024
	readtimeout    = 1500 //nolint

	// icmpWriteWorkers controls how many goroutines drain icmpPacketSend.
	// A single worker serialises every WriteTo retry-sleep and made
	// ICMP host discovery O(n) slow for large CIDRs (issue #1672). The
	// shared icmpConn4/icmpConn6 PacketConns are safe for concurrent
	// WriteTo (net.PacketConn guarantee), so the workers fan out without
	// new file descriptors. 8 is a conservative default that lets retry
	// sleeps overlap while keeping goroutine overhead negligible.
	icmpWriteWorkers = 8
)

const (
	Init State = iota
	HostDiscovery
	Scan
	Done
	Guard
)

type Phase struct {
	sync.RWMutex
	State
}

func (phase *Phase) Is(state State) bool {
	phase.RLock()
	defer phase.RUnlock()

	return phase.State == state
}

func (phase *Phase) Set(state State) {
	phase.Lock()
	defer phase.Unlock()

	phase.State = state
}

// PkgFlag represent the TCP packet flag
type PkgFlag int

const (
	Syn PkgFlag = iota
	Ack
	IcmpEchoRequest
	IcmpTimestampRequest
	IcmpAddressMaskRequest
	Arp
	Ndp
)

type Scanner struct {
	retries       int
	rate          int
	portThreshold int
	timeout       time.Duration
	proxyDialer   proxy.Dialer

	Ports    []*port.Port
	IPRanger *ipranger.IPRanger

	HostDiscoveryResults *result.Result
	ScanResults          *result.Result
	NetworkInterface     *net.Interface
	cdn                  *cdncheck.Client
	tcpsequencer         *TCPSequencer
	stream               bool
	ScanType             string
	ListenHandler        *ListenHandler
	OnReceive            result.ResultFn
	workersWg            sync.WaitGroup
	// cancelWorkers cancels the context that drives the result workers so that
	// Close can release them even when the scan context has not been cancelled
	// yet (e.g. Close called out of order or on early teardown). Without it
	// Close blocks forever on workersWg.Wait.
	cancelWorkers context.CancelFunc
	// closeOnce makes Close idempotent so a second call does not panic on the
	// already-niled ListenHandler or double-cancel.
	closeOnce sync.Once
	// UDPProbeProvider supplies per-port UDP payloads when the
	// scanner runs in -uP mode. Keeping it on the Scanner (rather
	// than as a package-global) lets independent runners coexist in
	// the same process without clobbering each other; SetUDPProbeProvider
	// also pushes the value into the ListenHandler so the raw send
	// path sees it.
	UDPProbeProvider UDPProbeProvider
	// LocalDialFailures counts connect probes that failed for lack of local
	// sockets or source ports, which hides open ports as closed.
	LocalDialFailures atomic.Uint64
}

// PkgSend is a TCP package
type PkgSend struct {
	ListenHandler *ListenHandler
	ip            string
	port          *port.Port
	flag          PkgFlag
	SourceIP      string
}

// PkgResult contains the results of sending TCP packages
type PkgResult struct {
	ipv4   string
	ipv6   string
	port   *port.Port
	mac    string
	closed bool
}

var (
	pingIcmpEchoRequestCallback      func(ip string, timeout time.Duration) bool              //nolint
	pingIcmpTimestampRequestCallback func(ip string, timeout time.Duration) bool              //nolint
	EnableTLSDetection               = envutil.GetEnvOrDefault("ENABLE_TLS_DETECTION", false) // Enable TLS detection for connect scans
)

// NewScanner creates a new full port scanner that scans all ports using SYN packets.
func NewScanner(options *Options) (*Scanner, error) {
	iprang, err := ipranger.New()
	if err != nil {
		return nil, err
	}

	var nPolicyOptions networkpolicy.Options
	if options.NetworkPolicyOptions != nil {
		nPolicyOptions = *options.NetworkPolicyOptions
	}
	// a new slice: appending to the caller's deny list would carry ExcludedIps
	// into every scanner built later from the same NetworkPolicyOptions
	nPolicyOptions.DenyList = slices.Concat(nPolicyOptions.DenyList, options.ExcludedIps)
	nPolicy, err := networkpolicy.New(nPolicyOptions)
	if err != nil {
		return nil, err
	}
	iprang.Np = nPolicy

	scanner := &Scanner{
		timeout:       options.Timeout,
		retries:       options.Retries,
		rate:          options.Rate,
		portThreshold: options.PortThreshold,
		tcpsequencer:  NewTCPSequencer(),
		IPRanger:      iprang,
		OnReceive:     options.OnReceive,
	}

	scanner.HostDiscoveryResults = result.NewResult()
	scanner.ScanResults = result.NewResult()
	if options.ExcludeCdn || options.OutputCdn {
		scanner.cdn = cdncheck.New()
	}

	var auth *proxy.Auth = nil

	if options.ProxyAuth != "" && strings.Contains(options.ProxyAuth, ":") {
		credentials := strings.SplitN(options.ProxyAuth, ":", 2)
		var user, password string
		user = credentials[0]
		if len(credentials) == 2 {
			password = credentials[1]
		}
		auth = &proxy.Auth{User: user, Password: password}
	}

	if options.Proxy != "" {
		proxyAddr, urlAuth := ProxyAddress(options.Proxy)
		if auth == nil {
			auth = urlAuth
		}
		proxyDialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, &net.Dialer{Timeout: limits.TimeoutWithProxy(options.Timeout)})
		if err != nil {
			return nil, err
		}
		scanner.proxyDialer = proxyDialer
	}

	scanner.stream = options.Stream

	for {
		handler, acquireErr := Acquire(options)
		if acquireErr == nil {
			scanner.ListenHandler = handler
			break
		}
		if options.ScanType == TypeSyn {
			gologger.Info().Msgf("syn scan is not possible (%s), falling back to connect scan", acquireErr)
			options.ScanType = TypeConnect
			continue
		}
		return scanner, acquireErr
	}

	scanner.ScanType = options.ScanType
	return scanner, err
}

// ProxyAddress extracts the host:port that proxy.SOCKS5 dials from the -proxy
// value. The DNS-over-SOCKS5 and -sV dialers both take a URL and add the scheme
// when it is missing, so "socks5://host:port" is a supported way to pass a
// proxy; proxy.SOCKS5 itself only accepts host:port and rejected the URL form
// in every dial ("too many colons in address"), which the connect scan reported
// as a closed port. Values that are not a socks5 URL are returned unchanged.
// Credentials embedded in the URL are used when -proxy-auth is not set.
func ProxyAddress(value string) (string, *proxy.Auth) {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || (u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return value, nil
	}
	if u.User != nil {
		if password, ok := u.User.Password(); ok {
			return u.Host, &proxy.Auth{User: u.User.Username(), Password: password}
		}
	}
	return u.Host, nil
}

// Close the scanner and terminate all workers
func (s *Scanner) Close() error {
	s.closeOnce.Do(func() {
		if s.cancelWorkers != nil {
			s.cancelWorkers()
		}
		s.workersWg.Wait()
		if s.ListenHandler != nil {
			s.ListenHandler.Release()
			s.ListenHandler = nil
		}
	})

	return nil
}

// StartWorkers of the scanner
func (s *Scanner) StartWorkers(ctx context.Context) {
	ctx, s.cancelWorkers = context.WithCancel(ctx)
	s.workersWg.Add(3)
	go func() {
		defer s.workersWg.Done()
		s.ICMPResultWorker(ctx)
	}()
	go func() {
		defer s.workersWg.Done()
		s.TCPResultWorker(ctx)
	}()
	go func() {
		defer s.workersWg.Done()
		s.UDPResultWorker(ctx)
	}()
}

// EnqueueICMP outgoing ICMP packets
func (s *Scanner) EnqueueICMP(ip string, pkgtype PkgFlag) {
	icmpPacketSend <- &PkgSend{
		ListenHandler: s.ListenHandler,
		ip:            ip,
		flag:          pkgtype,
	}
}

// EnqueueEthernet outgoing Ethernet packets
func (s *Scanner) EnqueueEthernet(ip string, pkgtype PkgFlag) {
	ethernetPacketSend <- &PkgSend{
		ListenHandler: s.ListenHandler,
		ip:            ip,
		flag:          pkgtype,
	}
}

// EnqueueTCP outgoing TCP packets
func (s *Scanner) EnqueueTCP(ip string, pkgtype PkgFlag, ports ...*port.Port) {
	for _, port := range ports {
		transportPacketSend <- &PkgSend{
			ListenHandler: s.ListenHandler,
			ip:            ip,
			port:          port,
			flag:          pkgtype,
		}
	}
}

// EnqueueTCP outgoing TCP packets
func (s *Scanner) EnqueueUDP(ip string, ports ...*port.Port) {
	for _, port := range ports {
		transportPacketSend <- &PkgSend{
			ListenHandler: s.ListenHandler,
			ip:            ip,
			port:          port,
		}
	}
}

// ICMPResultWorker handles ICMP responses (used only during probes)
func (s *Scanner) ICMPResultWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ip := <-s.ListenHandler.HostDiscoveryChan:
			if s.ListenHandler.Phase.Is(HostDiscovery) {
				gologger.Debug().Msgf("Received ICMP response from %s\n", ip.ipv4)
				if ip.ipv4 != "" {
					s.HostDiscoveryResults.AddIp(ip.ipv4)
					s.HostDiscoveryResults.SetMACAddress(ip.ipv4, ip.mac)
				}
				if ip.ipv6 != "" {
					s.HostDiscoveryResults.AddIp(ip.ipv6)
					s.HostDiscoveryResults.SetMACAddress(ip.ipv6, ip.mac)
				}
			}
		}
	}
}

// TCPResultWorker handles probes and scan results
func (s *Scanner) TCPResultWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ip := <-s.ListenHandler.TcpChan:
			if ip.closed {
				s.addClosed(ip)
				continue
			}
			// Reply authenticity is enforced upstream by the SYN-cookie check
			// in the raw read path: a SYN-ACK only reaches this channel if its
			// Ack matched the cookie we encoded into the probe's sequence
			// number. That is a stronger guarantee than a target-set membership
			// lookup (which also accepts unrelated in-range traffic) and it
			// avoids the per-response disk-backed Hosts lookups, so no
			// IPRanger.ContainsAny check is needed here.

			if s.OnReceive != nil {
				singlePort := []*port.Port{ip.port}
				if ip.ipv4 != "" {
					s.OnReceive(&result.HostResult{IP: ip.ipv4, Ports: singlePort})
				}
				if ip.ipv6 != "" {
					s.OnReceive(&result.HostResult{IP: ip.ipv6, Ports: singlePort})
				}
			}
			if s.ListenHandler.Phase.Is(HostDiscovery) {
				gologger.Debug().Msgf("Received Transport (TCP|UDP) probe response from ipv4:%s ipv6:%s port:%d\n", ip.ipv4, ip.ipv6, ip.port.Port)
				if ip.ipv4 != "" {
					s.HostDiscoveryResults.AddIp(ip.ipv4)
				}
				if ip.ipv6 != "" {
					s.HostDiscoveryResults.AddIp(ip.ipv6)
				}
			} else if s.ListenHandler.Phase.Is(Scan) || s.stream {
				gologger.Debug().Msgf("Received Transport (TCP) scan response from ipv4:%s ipv6:%s port:%d\n", ip.ipv4, ip.ipv6, ip.port.Port)
				if ip.ipv4 != "" {
					s.ScanResults.AddPort(ip.ipv4, ip.port)
				}
				if ip.ipv6 != "" {
					s.ScanResults.AddPort(ip.ipv6, ip.port)
				}
			}
		}
	}
}

func (s *Scanner) addClosed(ip *PkgResult) {
	if !s.ListenHandler.Phase.Is(Scan) && !s.stream {
		return
	}
	if ip.ipv4 != "" {
		s.ScanResults.AddClosedPort(ip.ipv4, ip.port)
	}
	if ip.ipv6 != "" {
		s.ScanResults.AddClosedPort(ip.ipv6, ip.port)
	}
}

// UDPResultWorker handles probes and scan results
func (s *Scanner) UDPResultWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ip := <-s.ListenHandler.UdpChan:
			srcIP4WithPort := net.JoinHostPort(ip.ipv4, ip.port.String())
			srcIP6WithPort := net.JoinHostPort(ip.ipv6, ip.port.String())
			isIPInRange := s.IPRanger.ContainsAny(srcIP4WithPort, srcIP6WithPort, ip.ipv4, ip.ipv6)
			if !isIPInRange {
				gologger.Debug().Msgf("Discarding Transport packet from non target ips: ip4=%s ip6=%s\n", ip.ipv4, ip.ipv6)
				continue
			}

			if s.ListenHandler.Phase.Is(HostDiscovery) {
				gologger.Debug().Msgf("Received UDP probe response from ipv4:%s ipv6:%s port:%d\n", ip.ipv4, ip.ipv6, ip.port.Port)
				if ip.ipv4 != "" {
					s.HostDiscoveryResults.AddIp(ip.ipv4)
				}
				if ip.ipv6 != "" {
					s.HostDiscoveryResults.AddIp(ip.ipv6)
				}
			} else if s.ListenHandler.Phase.Is(Scan) || s.stream {
				gologger.Debug().Msgf("Received Transport (UDP) scan response from from ipv4:%s ipv6:%s port:%d\n", ip.ipv4, ip.ipv6, ip.port.Port)
				if ip.ipv4 != "" {
					s.ScanResults.AddPort(ip.ipv4, ip.port)
				}
				if ip.ipv6 != "" {
					s.ScanResults.AddPort(ip.ipv6, ip.port)
				}
			}
		}
	}
}

// ScanSyn a target ip
func (s *Scanner) ScanSyn(ip string) {
	for _, port := range s.Ports {
		s.EnqueueTCP(ip, Syn, port)
	}
}

// GetInterfaceFromIP gets the name of the network interface from local ip address
func GetInterfaceFromIP(ip net.IP) (*net.Interface, error) {
	address := ip.String()

	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, i := range interfaces {
		byNameInterface, err := net.InterfaceByName(i.Name)
		if err != nil {
			return nil, err
		}

		addresses, err := byNameInterface.Addrs()
		if err != nil {
			return nil, err
		}

		for _, v := range addresses {
			// Check if the IP for the current interface is our
			// source IP. If yes, return the interface
			if strings.HasPrefix(v.String(), address+"/") {
				return byNameInterface, nil
			}
		}
	}

	return nil, fmt.Errorf("no interface found for ip %s", address)
}

// localAddrFor returns the source address to dial from: the configured source
// ip of the target's family, as an address of the protocol being dialed. A
// source ip of the other family cannot reach the target, so none is used.
func localAddrFor(lh *ListenHandler, host string, proto protocol.Protocol) net.Addr {
	if lh == nil {
		return nil
	}
	var src net.IP
	if target := net.ParseIP(host); target != nil && target.To4() == nil {
		src = lh.SourceIP6
	} else {
		src = lh.SourceIp4
	}
	if src == nil {
		return nil
	}
	if proto == protocol.UDP {
		return &net.UDPAddr{IP: src}
	}
	return &net.TCPAddr{IP: src}
}

// dialTarget opens a connection to the target port over the transport the
// connect scan uses: the configured SOCKS5 proxy when one is set, otherwise a
// dialer bound to the configured source ip. When fallbackUnbound is set and a
// direct dial cannot bind the source address, it retries without the source
// binding, as verification always did before. Every probe of a target - the
// scan itself and the -verify re-check - has to go through it, otherwise a
// probe silently takes a different egress path than the scan.
func (s *Scanner) dialTarget(host string, p *port.Port, timeout time.Duration, fallbackUnbound bool) (net.Conn, error) {
	hostport := net.JoinHostPort(host, fmt.Sprint(p.Port))
	if s.proxyDialer == nil {
		dialer := net.Dialer{Timeout: timeout}
		dialer.LocalAddr = localAddrFor(s.ListenHandler, host, p.Protocol)
		conn, err := dialer.Dial(p.Protocol.String(), hostport)
		if fallbackUnbound && err != nil && dialer.LocalAddr != nil && isAddrNotAvailable(err) {
			// A SYN scan may use a source address this host does not own. Fall
			// back to the unbound dial verification used before so the port is
			// not dropped.
			dialer.LocalAddr = nil
			return dialer.Dial(p.Protocol.String(), hostport)
		}
		return conn, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), limits.TimeoutWithProxy(timeout))
	defer cancel()
	proxyDialer, ok := s.proxyDialer.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("invalid proxy dialer")
	}
	return proxyDialer.DialContext(ctx, p.Protocol.String(), hostport)
}

// udpProbeReadSize bounds the datagram probeUDP reads. The payload is never
// inspected, so the buffer only has to be large enough that an ordinary reply
// fits; a larger one is still an answer, either truncated silently (unix) or
// reported as a message-too-long error (windows). 8192 is the buffer the
// previous io.Copy loop used.
const udpProbeReadSize = 8192

// probeUDP sends one probe on a connected UDP socket and waits for one
// datagram back. Any datagram counts as a response, including a zero-length
// one: an echo of the default empty probe or a bare acknowledgement still
// means the port answered. The previous loop counted bytes and kept reading
// for a second datagram, so a service that replied with an empty payload
// looked closed, and every open UDP port also held its socket until -timeout
// expired.
func probeUDP(conn net.Conn, payload []byte, timeout time.Duration) (bool, error) {
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return false, err
	}
	if _, err := conn.Write(payload); err != nil {
		return false, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return false, err
	}
	var reply [udpProbeReadSize]byte
	if _, err := conn.Read(reply[:]); err != nil {
		// A reply bigger than the buffer is still a reply: windows reports it
		// as a message-too-long error, and unix truncates without one.
		if isMessageTooLong(err) {
			return true, nil
		}
		// A port that stays silent is a negative result, not a failure: the
		// read simply timed out. On a connected UDP socket an ICMP
		// port-unreachable surfaces as a refusal, which also means the port
		// is not open.
		if os.IsTimeout(err) || IsRefused(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// ConnectPort a single host and port
func (s *Scanner) ConnectPort(host, payload string, p *port.Port, timeout time.Duration) (bool, error) {
	conn, err := s.dialTarget(host, p, timeout, false)
	if err != nil {
		s.countLocalFailure(err)
		return false, err
	}
	defer func() {
		_ = conn.Close()
	}()

	// udp needs data probe
	switch p.Protocol {
	case protocol.UDP:
		// When the caller did not pass a custom payload (-cp), let the
		// configured per-scanner UDPProbeProvider produce one for the
		// destination port. With no provider the bytes stay empty
		// and the legacy behavior is preserved.
		body := []byte(payload)
		if len(body) == 0 {
			body = s.udpProbePayload(p.Port)
		}
		return probeUDP(conn, body, timeout)
	case protocol.TCP:
		// Perform TLS detection for TCP connections if enabled
		if EnableTLSDetection {
			//nolint
			p.TLS = netutil.DetectTLS(conn, host, timeout)
		}
	}

	return true, err
}
