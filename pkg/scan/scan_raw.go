//go:build linux || darwin || windows

package scan

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/freeport"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gopacket"
	"github.com/projectdiscovery/gopacket/layers"
	"github.com/projectdiscovery/gopacket/pcap"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/routing"
	iputil "github.com/projectdiscovery/utils/ip"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var (
	handlers *Handlers
)

// Handlers contains the list of pcap handlers
type Handlers struct {
	InterfaceHandle   map[string]*pcap.Handle
	TransportActive   []*pcap.Handle
	LoopbackHandlers  []*pcap.Handle
	TransportInactive []*pcap.InactiveHandle
	EthernetActive    []*pcap.Handle
	EthernetInactive  []*pcap.InactiveHandle
}

func init() {
	// Only wire the indirection used by Acquire/Release in scan_common.go
	// (which is not build-constrained, so it cannot reference these raw-socket
	// symbols directly). No sockets, goroutines or pcap handles are created at
	// import time anymore: everything is brought up lazily on the first SYN
	// scan via ensureRawInfra.
	buildHandlerFn = buildListenHandler
	ensureRawInfraFn = ensureRawInfra
	captureDropsFn = captureDrops
}

func captureDrops() uint64 {
	rawInfraMu.Lock()
	defer rawInfraMu.Unlock()
	if !rawInfraOK || handlers == nil {
		return 0
	}
	var dropped uint64
	for _, h := range slices.Concat(handlers.TransportActive, handlers.LoopbackHandlers, handlers.EthernetActive) {
		if stats, err := h.Stats(); err == nil {
			dropped += uint64(stats.PacketsDropped)
		}
	}
	return dropped
}

var (
	rawInfraMu sync.Mutex
	rawInfraOK bool
)

// ensureRawInfra lazily brings up the process-wide raw scan infrastructure
// (icmp sockets, pcap capture, write/read workers) the first time a privileged
// SYN scan needs it. Handlers are still created on demand per scan; the capture
// filter is port-independent (flag based) so newly acquired handlers require no
// filter changes and any number of scans can run in parallel.
func ensureRawInfra() bool {
	rawInfraMu.Lock()
	defer rawInfraMu.Unlock()

	// Guard on success rather than sync.Once so a transient setup failure (e.g. a
	// momentarily bad interface) does not permanently disable raw scanning for
	// the rest of a long-lived process; a later scan can retry from scratch.
	if rawInfraOK {
		return true
	}
	if PkgRouter == nil || !privileges.IsPrivileged {
		return false
	}

	transportPacketSend = make(chan *PkgSend, packetSendSize)

	var err error
	icmpConn4, err = icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		gologger.Debug().Msgf("could not setup ip4:icmp: %s", err)
	}
	icmpConn6, err = icmp.ListenPacket("ip6:icmp", "::")
	if err != nil {
		gologger.Debug().Msgf("could not setup ip6:icmp: %s", err)
	}

	icmpPacketSend = make(chan *PkgSend, packetSendSize)
	ethernetPacketSend = make(chan *PkgSend, packetSendSize)

	handlers = &Handlers{
		InterfaceHandle: make(map[string]*pcap.Handle),
	}
	if err := SetupHandlers(); err != nil {
		gologger.Error().Msgf("could not setup handlers: %s\n", err)
		// SetupHandlers cleans up its own partial pcap handles; drop the rest of
		// the half-initialized state so the next call retries cleanly.
		if icmpConn4 != nil {
			_ = icmpConn4.Close()
			icmpConn4 = nil
		}
		if icmpConn6 != nil {
			_ = icmpConn6.Close()
			icmpConn6 = nil
		}
		transportPacketSend = nil
		icmpPacketSend = nil
		ethernetPacketSend = nil
		handlers = nil
		return false
	}
	if len(handlers.TransportActive)+len(handlers.LoopbackHandlers) == 0 {
		gologger.Error().Msgf("could not open any pcap capture interface (is Npcap/libpcap installed?)")
		if icmpConn4 != nil {
			_ = icmpConn4.Close()
			icmpConn4 = nil
		}
		if icmpConn6 != nil {
			_ = icmpConn6.Close()
			icmpConn6 = nil
		}
		transportPacketSend = nil
		icmpPacketSend = nil
		ethernetPacketSend = nil
		handlers = nil
		return false
	}
	go TransportReadWorker()
	go TransportWriteWorker()
	// One reader per icmp family routes replies to whichever handlers are
	// currently in the host-discovery phase. A single shared reader avoids
	// multiple per-scan handlers stealing each other's replies off the
	// shared conn.
	go icmpReadWorker4()
	go icmpReadWorker6()
	// Spawn multiple ICMP write workers: ranging over icmpPacketSend from
	// several goroutines is safe, and concurrent WriteTo on the shared
	// icmpConn4/icmpConn6 is supported by net.PacketConn. With one worker
	// the per-host retry-sleep inside PingIcmp*RequestAsync serialises the
	// whole scan; fanning out lets those sleeps overlap. See #1672.
	for i := 0; i < icmpWriteWorkers; i++ {
		go ICMPWriteWorker()
	}
	go EthernetWriteWorker(ethernetPacketSend)
	rawInfraOK = true
	return true
}

func buildListenHandler() (*ListenHandler, error) {
	listenHandler := NewListenHandler()
	if port, err := freeport.GetFreeTCPPort(""); err != nil {
		return nil, fmt.Errorf("could not setup get free port: %s", err)
	} else {
		listenHandler.Port = port.Port
	}

	listenHandler.TcpChan = make(chan *PkgResult, chanSize)
	listenHandler.UdpChan = make(chan *PkgResult, chanSize)
	listenHandler.HostDiscoveryChan = make(chan *PkgResult, chanSize)

	var err error
	listenHandler.TcpConn4, err = net.ListenIP("ip4:tcp", &net.IPAddr{IP: net.ParseIP("0.0.0.0")})
	if err != nil {
		// Windows forbids bind() on raw IPPROTO_TCP sockets. SYN scans there
		// use Npcap for both inject and capture instead of ListenIP.
		// macOS non-root (BPF access granted via ChmodBPF/access_bpf) also
		// cannot open raw IP sockets; it uses the pcap inject path instead.
		if runtime.GOOS == "windows" {
			gologger.Debug().Msgf("ip4:tcp raw socket unavailable (%s); using npcap for SYN transmit", err)
		} else if runtime.GOOS == "darwin" {
			gologger.Debug().Msgf("ip4:tcp raw socket unavailable (%s); using pcap for SYN transmit", err)
		} else {
			return nil, fmt.Errorf("could not setup ip4:tcp: %s", err)
		}
	}
	listenHandler.UdpConn4, err = net.ListenIP("ip4:udp", &net.IPAddr{IP: net.ParseIP("0.0.0.0")})
	if err != nil {
		if runtime.GOOS == "darwin" {
			gologger.Debug().Msgf("ip4:udp raw socket unavailable (%s); UDP scan unavailable", err)
		} else {
			return nil, fmt.Errorf("could not setup ip4:udp: %s", err)
		}
	}

	listenHandler.TcpConn6, _ = net.ListenIP("ip6:tcp", &net.IPAddr{IP: net.ParseIP("::")})

	listenHandler.UdpConn6, _ = net.ListenIP("ip6:udp", &net.IPAddr{IP: net.ParseIP("::")})

	// icmp replies are handled by the process-global icmpReadWorker4/6; these
	// per-handler workers only drain the raw transport sockets so their kernel
	// receive buffers do not fill. They exit when Release closes the conns.
	if listenHandler.TcpConn4 != nil {
		go listenHandler.TcpReadWorker4()
	}
	go listenHandler.TcpReadWorker6()
	if listenHandler.UdpConn4 != nil {
		go listenHandler.UdpReadWorker4()
	}
	go listenHandler.UdpReadWorker6()
	return listenHandler, nil
}

// ICMPWriteWorker writes packet to the network layer
func ICMPWriteWorker() {
	for pkg := range icmpPacketSend {
		switch pkg.flag {
		case IcmpEchoRequest:
			PingIcmpEchoRequestAsync(pkg.ip)
		case IcmpTimestampRequest:
			PingIcmpTimestampRequestAsync(pkg.ip)
		case IcmpAddressMaskRequest:
			PingIcmpAddressMaskRequestAsync(pkg.ip)
		case Ndp:
			PingNdpRequestAsync(pkg.ip)
		}
	}
}

// EthernetWriteWorker writes packet to the network layer
func EthernetWriteWorker(ch <-chan *PkgSend) {
	for pkg := range ch {
		switch pkg.flag {
		case Arp:
			ArpRequestAsync(pkg.ip)
		}
	}
}

// TCPWriteWorker that sends out TCP|UDP packets
func TransportWriteWorker() {
	for pkg := range transportPacketSend {
		SendAsyncPkg(pkg.ListenHandler, pkg.ip, pkg.port, pkg.flag)
	}
}

// SendAsyncPkg sends a single packet to a port
func SendAsyncPkg(listenHandler *ListenHandler, ip string, p *port.Port, pkgFlag PkgFlag) {
	isIP4 := iputil.IsIPv4(ip)
	isIP6 := iputil.IsIPv6(ip)
	isTCP := p.Protocol == protocol.TCP
	isUDP := p.Protocol == protocol.UDP
	switch {
	case isIP4 && isTCP:
		sendAsyncTCP4(listenHandler, ip, p, pkgFlag)
	case isIP4 && isUDP:
		sendAsyncUDP4(listenHandler, ip, p, pkgFlag)
	case isIP6 && isTCP:
		sendAsyncTCP6(listenHandler, ip, p, pkgFlag)
	case isIP6 && isUDP:
		sendAsyncUDP6(listenHandler, ip, p, pkgFlag)
	}
}

func sendAsyncTCP4(listenHandler *ListenHandler, ip string, p *port.Port, pkgFlag PkgFlag) {
	// Construct all the network layers we need.
	var eth layers.Ethernet
	ip4 := layers.IPv4{
		DstIP:    net.ParseIP(ip),
		Version:  4,
		TTL:      255,
		Protocol: layers.IPProtocolTCP,
	}

	hasSourceIp := listenHandler.SourceIp4 != nil
	// Windows cannot open raw IPPROTO_TCP sockets; always send via Npcap L2.
	// Bound sources stay on the raw IP socket path — SourceHW alone must not
	// force Ethernet framing after a successful BindSourceIP.
	usePcap := listenHandler.TcpConn4 == nil ||
		(hasSourceIp && listenHandler.SourceHW != nil && !listenHandler.SourceBound4)
	var iface *net.Interface
	if hasSourceIp && listenHandler.SourceHW != nil && !listenHandler.SourceBound4 {
		// NOTE(dwisiswant0): Only attempt to use ethernet framing if we have
		// both source IP and HW.
		itf, gateway, _, err := PkgRouter.RouteWithSrc(listenHandler.SourceHW, listenHandler.SourceIp4, ip4.DstIP)
		if err != nil {
			gologger.Debug().Msgf("could not find route to host %s:%d: %s\n", ip, p.Port, err)
			return
		}
		dstMAC, err := linkDestinationMAC(gateway, ip4.DstIP)
		if err != nil {
			gologger.Debug().Msgf("could not find gateway MAC %s:%d: %s\n", ip, p.Port, err)
			return
		}

		eth = layers.Ethernet{
			EthernetType: layers.EthernetTypeIPv4,
			SrcMAC:       listenHandler.SourceHW,
			DstMAC:       dstMAC,
		}
		ip4.SrcIP = listenHandler.SourceIp4
		iface = itf
	} else if usePcap {
		var itf *net.Interface
		var gateway, sourceIP net.IP
		var err error
		if hasSourceIp {
			// Keep the caller-configured source IP; only resolve iface/gateway.
			itf, gateway, _, err = PkgRouter.RouteWithSrc(listenHandler.SourceHW, listenHandler.SourceIp4, ip4.DstIP)
			sourceIP = listenHandler.SourceIp4
		} else {
			itf, gateway, sourceIP, err = PkgRouter.Route(ip4.DstIP)
		}
		if err != nil {
			gologger.Debug().Msgf("could not find route to host %s:%d: %s\n", ip, p.Port, err)
			return
		} else if sourceIP == nil || itf == nil {
			gologger.Debug().Msgf("could not find correct source ipv4 for %s:%d\n", ip, p.Port)
			return
		}
		srcHW := listenHandler.SourceHW
		if len(srcHW) == 0 {
			srcHW = itf.HardwareAddr
		}
		if len(srcHW) == 0 {
			gologger.Debug().Msgf("could not find source MAC for %s:%d\n", ip, p.Port)
			return
		}
		dstMAC, err := linkDestinationMAC(gateway, ip4.DstIP)
		if err != nil {
			gologger.Debug().Msgf("could not find gateway MAC %s:%d: %s\n", ip, p.Port, err)
			return
		}
		eth = layers.Ethernet{
			EthernetType: layers.EthernetTypeIPv4,
			SrcMAC:       srcHW,
			DstMAC:       dstMAC,
		}
		ip4.SrcIP = sourceIP
		iface = itf
	} else {
		if hasSourceIp {
			// NOTE(dwisiswant0): We have source IP but no HW, so use it
			// regular raw socket
			ip4.SrcIP = listenHandler.SourceIp4
		} else {
			_, _, sourceIP, err := PkgRouter.Route(ip4.DstIP)
			if err != nil {
				gologger.Debug().Msgf("could not find route to host %s:%d: %s\n", ip, p.Port, err)
				return
			} else if sourceIP == nil {
				gologger.Debug().Msgf("could not find correct source ipv4 for %s:%d\n", ip, p.Port)
				return
			}
			ip4.SrcIP = sourceIP
		}
	}

	tcpOption := layers.TCPOption{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   []byte{0x05, 0xB4},
	}

	seq := tcpsequencer.Next()
	if pkgFlag == Syn {
		// SYN cookie: lets the receive path verify the returning SYN-ACK.
		seq = SynCookie(ip4.DstIP, uint16(p.Port), uint16(listenHandler.Port))
	}

	tcp := layers.TCP{
		SrcPort: layers.TCPPort(listenHandler.Port),
		DstPort: layers.TCPPort(p.Port),
		Window:  1024,
		Seq:     seq,
		Options: []layers.TCPOption{tcpOption},
	}

	switch pkgFlag {
	case Syn:
		tcp.SYN = true
	case Ack:
		tcp.ACK = true
	}

	err := tcp.SetNetworkLayerForChecksum(&ip4)
	if err != nil {
		gologger.Debug().Msgf("Can not set network layer for %s:%d port: %s\n", ip, p.Port, err)
	}

	if usePcap && iface != nil && len(eth.DstMAC) > 0 {
		err = sendWithHandler(ip, iface, &eth, &ip4, &tcp)
	} else {
		if listenHandler.TcpConn4 == nil {
			gologger.Debug().Msgf("TcpConn4 is nil, cannot send packet to %s:%d\n", ip, p.Port)
			return
		}

		err = sendWithConn(ip, listenHandler.TcpConn4, &tcp)
	}

	if err != nil {
		gologger.Debug().Msgf("Can not send packet to %s:%d port: %s\n", ip, p.Port, err)
	}
}

// linkDestinationMAC resolves the next-hop Ethernet address: the gateway when
// routed, otherwise the on-link destination itself.
func linkDestinationMAC(gateway, dst net.IP) (net.HardwareAddr, error) {
	target := gateway
	if target == nil || target.IsUnspecified() {
		target = dst
	}
	if target == nil {
		return nil, errors.New("no link destination")
	}
	return routing.GetGatewayMac(target.String())
}

func sendAsyncUDP4(listenHandler *ListenHandler, ip string, p *port.Port, pkgFlag PkgFlag) {
	// Construct all the network layers we need.
	var eth layers.Ethernet
	ip4 := layers.IPv4{
		DstIP:    net.ParseIP(ip),
		Version:  4,
		TTL:      255,
		Protocol: layers.IPProtocolUDP,
	}

	hasSourceIp := listenHandler.SourceIp4 != nil
	// Windows forbids binding raw IPPROTO_UDP sockets and macOS non-root
	// (BPF access granted via ChmodBPF/access_bpf) cannot open raw IP
	// sockets at all; fall back to pcap injection for the datagram.
	usePcap := listenHandler.UdpConn4 == nil
	var iface *net.Interface
	if usePcap {
		var itf *net.Interface
		var gateway, sourceIP net.IP
		var err error
		if hasSourceIp {
			itf, gateway, _, err = PkgRouter.RouteWithSrc(listenHandler.SourceHW, listenHandler.SourceIp4, ip4.DstIP)
			sourceIP = listenHandler.SourceIp4
		} else {
			itf, gateway, sourceIP, err = PkgRouter.Route(ip4.DstIP)
		}
		if err != nil {
			gologger.Debug().Msgf("could not find route to host %s:%d: %s\n", ip, p.Port, err)
			return
		} else if sourceIP == nil || itf == nil {
			gologger.Debug().Msgf("could not find correct source ipv4 for %s:%d\n", ip, p.Port)
			return
		}
		srcHW := listenHandler.SourceHW
		if len(srcHW) == 0 {
			srcHW = itf.HardwareAddr
		}
		if len(srcHW) == 0 {
			gologger.Debug().Msgf("could not find source MAC for %s:%d\n", ip, p.Port)
			return
		}
		dstMAC, err := linkDestinationMAC(gateway, ip4.DstIP)
		if err != nil {
			gologger.Debug().Msgf("could not find gateway MAC %s:%d: %s\n", ip, p.Port, err)
			return
		}
		eth = layers.Ethernet{
			EthernetType: layers.EthernetTypeIPv4,
			SrcMAC:       srcHW,
			DstMAC:       dstMAC,
		}
		ip4.SrcIP = sourceIP
		iface = itf
	} else {
		_, _, sourceIP, err := PkgRouter.Route(ip4.DstIP)
		if err != nil {
			gologger.Debug().Msgf("could not find route to host %s:%d: %s\n", ip, p.Port, err)
			return
		} else if sourceIP == nil {
			gologger.Debug().Msgf("could not find correct source ipv4 for %s:%d\n", ip, p.Port)
			return
		}

		if hasSourceIp {
			ip4.SrcIP = listenHandler.SourceIp4
		} else {
			ip4.SrcIP = sourceIP
		}
	}

	udp := layers.UDP{
		SrcPort: layers.UDPPort(listenHandler.Port),
		DstPort: layers.UDPPort(p.Port),
	}

	if err := udp.SetNetworkLayerForChecksum(&ip4); err != nil {
		gologger.Debug().Msgf("Can not set network layer for %s:%d port: %s\n", ip, p.Port, err)
		return
	}

	if usePcap && iface != nil && len(eth.DstMAC) > 0 {
		layersToSend := append([]gopacket.SerializableLayer{&eth, &ip4}, listenHandler.udpLayersWithProbe(&udp, p.Port)...)
		if err := sendWithHandler(ip, iface, layersToSend...); err != nil {
			gologger.Debug().Msgf("Can not send packet to %s:%d port: %s\n", ip, p.Port, err)
		}
		return
	}
	if listenHandler.UdpConn4 == nil {
		gologger.Debug().Msgf("UdpConn4 is nil, cannot send packet to %s:%d\n", ip, p.Port)
		return
	}

	if err := sendWithConn(ip, listenHandler.UdpConn4, listenHandler.udpLayersWithProbe(&udp, p.Port)...); err != nil {
		gologger.Debug().Msgf("Can not send packet to %s:%d port: %s\n", ip, p.Port, err)
	}
}

func sendAsyncTCP6(listenHandler *ListenHandler, ip string, p *port.Port, pkgFlag PkgFlag) {
	// Construct all the network layers we need.
	ip6 := layers.IPv6{
		DstIP:      net.ParseIP(ip),
		Version:    6,
		HopLimit:   255,
		NextHeader: layers.IPProtocolTCP,
	}

	if listenHandler.SourceIP6 != nil {
		ip6.SrcIP = listenHandler.SourceIP6
	} else {
		sourceIP := sourceIP6For(ip6.DstIP)
		if sourceIP == nil {
			gologger.Debug().Msgf("could not find correct source ipv6 for %s:%d\n", ip, p.Port)
			return
		}
		ip6.SrcIP = sourceIP
	}

	tcpOption := layers.TCPOption{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   []byte{0x05, 0xB4},
	}

	// SYN uses a cookie so the receive path can verify the returning SYN-ACK;
	// other flags use the monotonic sequencer. Computing only the one needed
	// avoids a wasted atomic increment on the SYN hot path.
	var seq uint32
	if pkgFlag == Syn {
		seq = SynCookie(ip6.DstIP, uint16(p.Port), uint16(listenHandler.Port))
	} else {
		seq = tcpsequencer.Next()
	}

	tcp := layers.TCP{
		SrcPort: layers.TCPPort(listenHandler.Port),
		DstPort: layers.TCPPort(p.Port),
		Window:  1024,
		Seq:     seq,
		Options: []layers.TCPOption{tcpOption},
	}

	switch pkgFlag {
	case Syn:
		tcp.SYN = true
	case Ack:
		tcp.ACK = true
	}

	if err := tcp.SetNetworkLayerForChecksum(&ip6); err != nil {
		gologger.Debug().Msgf("Can not set network layer for %s:%d port: %s\n", ip, p.Port, err)
	} else {
		if listenHandler.TcpConn6 == nil {
			gologger.Debug().Msgf("TcpConn6 is nil, cannot send packet to %s:%d\n", ip, p.Port)
			return
		}

		if err := sendWithConnAddr(&net.IPAddr{IP: ip6.DstIP}, listenHandler.TcpConn6, &tcp); err != nil {
			gologger.Debug().Msgf("Can not send packet to %s:%d port: %s\n", ip, p.Port, err)
		}
	}
}

func sendAsyncUDP6(listenHandler *ListenHandler, ip string, p *port.Port, pkgFlag PkgFlag) {
	// Construct all the network layers we need.
	ip6 := layers.IPv6{
		DstIP:      net.ParseIP(ip),
		Version:    6,
		HopLimit:   255,
		NextHeader: layers.IPProtocolUDP,
	}

	if listenHandler.SourceIP6 != nil {
		ip6.SrcIP = listenHandler.SourceIP6
	} else {
		sourceIP := sourceIP6For(ip6.DstIP)
		if sourceIP == nil {
			gologger.Debug().Msgf("could not find correct source ipv6 for %s:%d\n", ip, p.Port)
			return
		}
		ip6.SrcIP = sourceIP
	}

	udp := layers.UDP{
		SrcPort: layers.UDPPort(listenHandler.Port),
		DstPort: layers.UDPPort(p.Port),
	}

	if err := udp.SetNetworkLayerForChecksum(&ip6); err != nil {
		gologger.Debug().Msgf("Can not set network layer for %s:%d port: %s\n", ip, p.Port, err)
	} else {
		if listenHandler.UdpConn6 == nil {
			gologger.Debug().Msgf("UdpConn6 is nil, cannot send packet to %s:%d\n", ip, p.Port)
			return
		}

		if err := sendWithConnAddr(&net.IPAddr{IP: ip6.DstIP}, listenHandler.UdpConn6, listenHandler.udpLayersWithProbe(&udp, p.Port)...); err != nil {
			gologger.Debug().Msgf("Can not send packet to %s:%d port: %s\n", ip, p.Port, err)
		}
	}
}

// dispatchHostDiscovery delivers a host-discovery result (icmp/arp reply) to
// every handler currently in the host-discovery phase. Sends are non-blocking
// so a slow or torn-down handler cannot stall the shared reader, and the
// snapshot is taken under the pool read lock so it composes with on-demand
// Acquire/Release.
func dispatchHostDiscovery(res *PkgResult) {
	listenHandlersMu.RLock()
	defer listenHandlersMu.RUnlock()
	for _, l := range ListenHandlers {
		if l.Phase != nil && l.Phase.Is(HostDiscovery) {
			select {
			case l.HostDiscoveryChan <- res:
			default:
			}
		}
	}
}

// icmpReadWorker4 reads ipv4 icmp replies from the shared conn and fans them
// out to the handlers doing host discovery.
func icmpReadWorker4() {
	if icmpConn4 == nil {
		return
	}
	data := make([]byte, 1500)
	for {
		n, addr, err := icmpConn4.ReadFrom(data)
		if err != nil {
			// Only a closed socket is terminal; this is the single process-global
			// reader, so bailing on a transient error (e.g. ENOBUFS under load)
			// would silently disable ICMP host discovery for the process lifetime.
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		rm, err := icmp.ParseMessage(ProtocolICMP, data[:n])
		if err != nil {
			continue
		}

		switch rm.Type {
		case ipv4.ICMPTypeEchoReply, ipv4.ICMPTypeTimestampReply:
			dispatchHostDiscovery(&PkgResult{ipv4: addr.String()})
		}
	}
}

// icmpReadWorker6 reads ipv6 icmp replies from the shared conn and fans them
// out to the handlers doing host discovery.
func icmpReadWorker6() {
	if icmpConn6 == nil {
		return
	}
	data := make([]byte, 1500)
	for {
		n, addr, err := icmpConn6.ReadFrom(data)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		rm, err := icmp.ParseMessage(ProtocolIPv6ICMP, data[:n])
		if err != nil {
			continue
		}

		switch rm.Type {
		case ipv6.ICMPTypeEchoReply:
			ip := addr.String()
			// check if it has [host]:port
			if ipSplit, _, err := net.SplitHostPort(ip); err == nil {
				ip = ipSplit
			}
			// drop zone
			if idx := strings.Index(ip, "%"); idx > 0 {
				ip = ip[:idx]
			}
			dispatchHostDiscovery(&PkgResult{ipv6: ip})
		}
	}
}

var defaultSerializeOptions = gopacket.SerializeOptions{
	FixLengths:       true,
	ComputeChecksums: true,
}

// send sends the given layers as a single packet on the network.
func sendWithConn(destIP string, conn net.PacketConn, l ...gopacket.SerializableLayer) error {
	return sendWithConnAddr(&net.IPAddr{IP: net.ParseIP(destIP)}, conn, l...)
}

// sendWithConnAddr is sendWithConn with an already-parsed destination, letting
// callers that hold the parsed net.IP (e.g. the IPv6 path, which needs it for
// the checksum) avoid a second net.ParseIP per packet.
func sendWithConnAddr(addr *net.IPAddr, conn net.PacketConn, l ...gopacket.SerializableLayer) error {
	var err error

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, defaultSerializeOptions, l...); err != nil {
		return err
	}
	data := buf.Bytes()

	for retries := 0; retries < maxRetries; retries++ {
		_, err = conn.WriteTo(data, addr)
		if err == nil {
			return nil
		}

		time.Sleep(time.Duration(sendDelayMsec) * time.Millisecond)
	}

	if err != nil {
		return fmt.Errorf("could not send packet to %s: %s", addr.IP, err)
	}

	return nil
}

// src6CacheCap bounds the IPv6 source-route cache so a scan over many distinct
// destinations cannot grow it without limit.
const src6CacheCap = 1 << 16

var (
	src6CacheMu sync.RWMutex
	src6Cache   = map[[16]byte]net.IP{}
)

// sourceIP6For returns the source IPv6 address the kernel uses to reach dst.
// The result is cached per exact destination: more-specific routes / policy
// routing can select different sources within a single /64, so prefix caching
// would checksum against the wrong source. Returns nil when no route is found
// (not cached, so a transient failure can recover).
func sourceIP6For(dst net.IP) net.IP {
	ip16 := dst.To16()
	if ip16 == nil || PkgRouter == nil {
		return nil
	}
	var key [16]byte
	copy(key[:], ip16)

	src6CacheMu.RLock()
	src, ok := src6Cache[key]
	src6CacheMu.RUnlock()
	if ok {
		return src
	}

	_, _, s, err := PkgRouter.Route(dst)
	if err != nil || s == nil {
		return nil
	}
	src6CacheMu.Lock()
	if len(src6Cache) < src6CacheCap {
		src6Cache[key] = s
	}
	src6CacheMu.Unlock()
	return s
}

func sendWithHandler(destIP string, iface *net.Interface, l ...gopacket.SerializableLayer) error {
	var err error

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, defaultSerializeOptions, l...); err != nil {
		return err
	}
	data := buf.Bytes()

	// find the correct handler
	handler, ok := handlers.InterfaceHandle[iface.Name]
	if handler == nil || !ok {
		return errors.New("could not find correct pcap handler")
	}

	for retries := 0; retries < maxRetries; retries++ {
		err = handler.WritePacketData(data)
		if err == nil {
			return nil
		}

		time.Sleep(time.Duration(sendDelayMsec) * time.Millisecond)
	}

	if err != nil {
		return fmt.Errorf("could not send packet to %s: %s", destIP, err)
	}

	return nil
}

// BindSourceIP rebinds the raw v4/v6 transport sockets to the given source
// addresses so the kernel emits packets with that source. The fast SYN sender
// and the plain raw send only write the transport header and otherwise let the
// kernel pick the source by route, so without this an explicit -source-ip is
// ignored. A nil address (or one this host does not own) leaves that family on
// its original 0.0.0.0/:: socket. Affected drain workers are restarted.
//
// It is a no-op on plain (non-raw) handlers that have no transport sockets.
func (l *ListenHandler) BindSourceIP(v4, v6 net.IP) {
	if v4 != nil && l.TcpConn4 != nil {
		l.SourceBound4 = l.rebind4(v4)
	}
	if v6 != nil && l.TcpConn6 != nil {
		l.SourceBound6 = l.rebind6(v6)
	}
}

func (l *ListenHandler) rebind4(ip net.IP) bool {
	tcp, err := net.ListenIP("ip4:tcp", &net.IPAddr{IP: ip})
	if err != nil {
		gologger.Warning().Msgf("could not bind source ip %s, using route source: %s\n", ip, err)
		return false
	}
	udp, err := net.ListenIP("ip4:udp", &net.IPAddr{IP: ip})
	if err != nil {
		_ = tcp.Close()
		gologger.Warning().Msgf("could not bind source ip %s, using route source: %s\n", ip, err)
		return false
	}
	if l.TcpConn4 != nil {
		_ = l.TcpConn4.Close()
	}
	if l.UdpConn4 != nil {
		_ = l.UdpConn4.Close()
	}
	l.TcpConn4 = tcp
	l.UdpConn4 = udp
	go l.TcpReadWorker4()
	go l.UdpReadWorker4()
	return true
}

func (l *ListenHandler) rebind6(ip net.IP) bool {
	tcp, err := net.ListenIP("ip6:tcp", &net.IPAddr{IP: ip})
	if err != nil {
		gologger.Warning().Msgf("could not bind source ip %s, using route source: %s\n", ip, err)
		return false
	}
	udp, err := net.ListenIP("ip6:udp", &net.IPAddr{IP: ip})
	if err != nil {
		_ = tcp.Close()
		gologger.Warning().Msgf("could not bind source ip %s, using route source: %s\n", ip, err)
		return false
	}
	if l.TcpConn6 != nil {
		_ = l.TcpConn6.Close()
	}
	if l.UdpConn6 != nil {
		_ = l.UdpConn6.Close()
	}
	l.TcpConn6 = tcp
	l.UdpConn6 = udp
	go l.TcpReadWorker6()
	go l.UdpReadWorker6()
	return true
}

// The drain workers capture their socket into a local before looping: rebind4/
// rebind6 can swap l.TcpConn*/l.UdpConn* under them, so reading the field every
// iteration would race the swap and could make an old worker start draining the
// freshly bound socket. Pinning the local keeps each worker bound to the socket
// it started on, which is closed on rebind/teardown so the worker then exits.
func (l *ListenHandler) TcpReadWorker4() {
	conn := l.TcpConn4
	if conn == nil {
		return
	}
	data := make([]byte, 4096)
	for {
		if _, _, err := conn.ReadFrom(data); err != nil {
			return
		}
	}
}

func (l *ListenHandler) TcpReadWorker6() {
	conn := l.TcpConn6
	if conn == nil {
		return
	}
	data := make([]byte, 4096)
	for {
		if _, _, err := conn.ReadFrom(data); err != nil {
			return
		}
	}
}

func (l *ListenHandler) UdpReadWorker4() {
	conn := l.UdpConn4
	if conn == nil {
		return
	}
	data := make([]byte, 4096)
	for {
		if _, _, err := conn.ReadFrom(data); err != nil {
			return
		}
	}
}
func (l *ListenHandler) UdpReadWorker6() {
	conn := l.UdpConn6
	if conn == nil {
		return
	}
	data := make([]byte, 4096)
	for {
		if _, _, err := conn.ReadFrom(data); err != nil {
			return
		}
	}
}

// SetupHandlerUnix on unix OS
func SetupHandlerUnix(interfaceName, bpfFilter string, protocols ...protocol.Protocol) error {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return err
	}
	pcapName := pcapDeviceForInterface(iface)

	for _, proto := range protocols {
		inactive, err := pcap.NewInactiveHandle(pcapName)
		if err != nil {
			return err
		}

		err = inactive.SetSnapLen(snaplen)
		if err != nil {
			return err
		}

		readTimeout := time.Duration(readtimeout) * time.Millisecond
		if err = inactive.SetTimeout(readTimeout); err != nil {
			CleanupHandlersUnix()
			return err
		}
		err = inactive.SetImmediateMode(true)
		if err != nil {
			return err
		}
		// Best-effort: a large capture buffer keeps reply bursts from large port
		// ranges from overflowing the kernel ring and silently dropping
		// SYN-ACKs. Failure is non-fatal; the handle keeps the OS default.
		if err = inactive.SetBufferSize(pcapBufferSize); err != nil {
			gologger.Debug().Msgf("could not set pcap buffer size on %s: %s", interfaceName, err)
		}

		switch proto {
		case protocol.TCP, protocol.UDP:
			handlers.TransportInactive = append(handlers.TransportInactive, inactive)
		case protocol.ARP:
			handlers.EthernetInactive = append(handlers.EthernetInactive, inactive)
		default:
			panic("protocol not supported")
		}

		handle, err := inactive.Activate()
		if err != nil {
			CleanupHandlersUnix()
			return err
		}

		err = handle.SetBPFFilter(bpfFilter)
		if err != nil {
			return err
		}
		switch proto {
		case protocol.TCP, protocol.UDP:
			if iface.Flags&net.FlagLoopback == net.FlagLoopback {
				handlers.LoopbackHandlers = append(handlers.LoopbackHandlers, handle)
			} else {
				handlers.TransportActive = append(handlers.TransportActive, handle)
			}
			// Always key by the net.Interface name so send paths that resolve
			// routes against net.Interfaces can find the handle, even when the
			// underlying pcap device name differs (Windows Npcap).
			handlers.InterfaceHandle[iface.Name] = handle
		case protocol.ARP:
			handlers.EthernetActive = append(handlers.EthernetActive, handle)
		default:
			panic("protocol not supported")
		}
	}

	return nil
}

// transportReaderCallback routes one decoded transport packet to every
// registered listen handler. It is the single point where a reply becomes a
// recorded port, so the cookie and decoy rejections both live here.
func transportReaderCallback(tcp layers.TCP, udp layers.UDP, srcIP4, srcIP6 string) {
	// Snapshot handlers under the registry lock, then deliver outside it.
	// Blocking channel sends must not hold listenHandlersMu or Release/Close
	// can deadlock when a result channel is full (e.g. -sV backpressure).
	listenHandlersMu.RLock()
	handlersSnap := make([]*ListenHandler, len(ListenHandlers))
	copy(handlersSnap, ListenHandlers)
	listenHandlersMu.RUnlock()

	for _, listenHandler := range handlersSnap {
		// We consider only incoming packets
		tcpPortMatches := tcp.DstPort == layers.TCPPort(listenHandler.Port)
		udpPortMatches := udp.DstPort == layers.UDPPort(listenHandler.Port)
		sourcePortMatches := tcpPortMatches || udpPortMatches
		switch {
		case !sourcePortMatches:
			gologger.Debug().Msgf("Discarding Transport packet from non target ips: ip4=%s ip6=%s tcp_dport=%d udp_dport=%d\n", srcIP4, srcIP6, tcp.DstPort, udp.DstPort)
		case listenHandler.Phase.Is(HostDiscovery):
			proto := protocol.TCP
			srcPort := int(tcp.SrcPort)
			if udpPortMatches {
				proto = protocol.UDP
				srcPort = int(udp.SrcPort)
			}
			select {
			case listenHandler.HostDiscoveryChan <- &PkgResult{ipv4: srcIP4, ipv6: srcIP6, port: &port.Port{Port: srcPort, Protocol: proto}}:
			case <-listenHandler.done:
			}
		case tcpPortMatches && tcp.SYN && tcp.ACK:
			if !verifySynCookie(srcIP4, srcIP6, uint16(tcp.SrcPort), uint16(tcp.DstPort), tcp.Ack) {
				gologger.Debug().Msgf("Discarding SYN-ACK with invalid cookie: ip4=%s ip6=%s port=%d\n", srcIP4, srcIP6, tcp.SrcPort)
				continue
			}
			// On-path SYN-proxies forge cookie-valid SYN-ACKs under scan
			// load. Reject the win=0 / no-options fingerprint before the
			// port is recorded as open; see isDecoySynAck.
			if isDecoySynAck(tcp) {
				gologger.Debug().Msgf("Discarding decoy SYN-ACK (win=0, no options): ip4=%s ip6=%s port=%d\n", srcIP4, srcIP6, tcp.SrcPort)
				continue
			}
			select {
			case listenHandler.TcpChan <- &PkgResult{ipv4: srcIP4, ipv6: srcIP6, port: &port.Port{Port: int(tcp.SrcPort), Protocol: protocol.TCP}}:
			case <-listenHandler.done:
			}
		case tcpPortMatches && tcp.RST && listenHandler.ReportClosed:
			if !verifySynCookie(srcIP4, srcIP6, uint16(tcp.SrcPort), uint16(tcp.DstPort), tcp.Ack) {
				continue
			}
			select {
			case listenHandler.TcpChan <- &PkgResult{ipv4: srcIP4, ipv6: srcIP6, port: &port.Port{Port: int(tcp.SrcPort), Protocol: protocol.TCP}, closed: true}:
			case <-listenHandler.done:
			}
		case udpPortMatches && udp.Length > 0: // needs a better matching of udp payloads
			select {
			case listenHandler.UdpChan <- &PkgResult{ipv4: srcIP4, ipv6: srcIP6, port: &port.Port{Port: int(udp.SrcPort), Protocol: protocol.UDP}}:
			case <-listenHandler.done:
			}
		}
	}
}

func TransportReadWorker() {
	var wgread sync.WaitGroup

	// In case of OSX, when we decode the data from 'loO' interface
	// always get [Ethernet] layer only.
	// with the help of data received from packetSource.Packets() we can
	// extract the high level layers like [IPv4, IPv6, TCP, UDP]
	loopBackScanCaseCallback := func(handler *pcap.Handle, wg *sync.WaitGroup) {
		defer wg.Done()
		packetSource := gopacket.NewPacketSource(handler, handler.LinkType())
		for packet := range packetSource.Packets() {
			tcp := &layers.TCP{}
			udp := &layers.UDP{}
			for _, layerType := range packet.Layers() {
				ipLayer := packet.Layer(layers.LayerTypeIPv4)
				if ipLayer == nil {
					ipLayer = packet.Layer(layers.LayerTypeIPv6)
					if ipLayer == nil {
						continue
					}
				}
				var srcIP4, srcIP6 string
				if ipv4, ok := ipLayer.(*layers.IPv4); ok {
					srcIP4 = ToString(ipv4.SrcIP)
				} else if ipv6, ok := ipLayer.(*layers.IPv6); ok {
					srcIP6 = ToString(ipv6.SrcIP)
				}

				var ok bool
				tcpLayer := packet.Layer(layers.LayerTypeTCP)
				if tcpLayer != nil {
					tcp, ok = tcpLayer.(*layers.TCP)
					if !ok {
						continue
					}
				}
				udpLayer := packet.Layer(layers.LayerTypeUDP)
				if udpLayer != nil {
					udp, ok = udpLayer.(*layers.UDP)
					if !ok {
						continue
					}
				}

				if layerType.LayerType() == layers.LayerTypeTCP || layerType.LayerType() == layers.LayerTypeUDP {
					transportReaderCallback(*tcp, *udp, srcIP4, srcIP6)
				}
			}
		}
	}

	// Loopback Readers
	for _, handler := range handlers.LoopbackHandlers {
		wgread.Add(1)
		go loopBackScanCaseCallback(handler, &wgread)
	}

	// Transport Readers (TCP|UDP)
	for _, handler := range handlers.TransportActive {
		wgread.Add(1)
		go func(handler *pcap.Handle) {
			defer wgread.Done()

			var (
				eth layers.Ethernet
				ip4 layers.IPv4
				ip6 layers.IPv6
				tcp layers.TCP
				udp layers.UDP
			)

			// Interfaces with MAC (Physical + Virtualized)
			parser4Mac := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &ip4, &tcp, &udp)
			parser6Mac := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &ip6, &tcp, &udp)
			// Interfaces without MAC (TUN/TAP)
			parser4NoMac := gopacket.NewDecodingLayerParser(layers.LayerTypeIPv4, &ip4, &tcp, &udp)
			parser6NoMac := gopacket.NewDecodingLayerParser(layers.LayerTypeIPv6, &ip6, &tcp, &udp)
			// A payload-bearing reply (TCP with data, or a UDP open-port response)
			// leaves a trailing Payload layer with no decoder, which otherwise makes
			// DecodeLayers return UnsupportedLayerType and drops the whole packet even
			// though the transport layer decoded fine. Ignore it: the transport layer
			// is already in the decoded slice.
			for _, p := range []*gopacket.DecodingLayerParser{parser4Mac, parser6Mac, parser4NoMac, parser6NoMac} {
				p.IgnoreUnsupported = true
			}

			var parsers []*gopacket.DecodingLayerParser
			parsers = append(parsers,
				parser4Mac, parser6Mac,
				parser4NoMac, parser6NoMac,
			)

			decoded := make([]gopacket.LayerType, 0, 8)

			// Read straight off the handle (zero-copy) instead of
			// gopacket.PacketSource.Packets(), which allocates a *gopacket.Packet
			// and hops through an extra goroutine+channel for every packet. On a
			// SYN scan every reply lands here, so this is the receive hot path.
			for {
				data, _, err := handler.ZeroCopyReadPacketData()
				if err != nil {
					if errors.Is(err, pcap.NextErrorTimeoutExpired) {
						continue
					}
					// EOF or a closed handle ends the reader; any other error is
					// treated as fatal to avoid spinning on a broken handle.
					return
				}
				for _, parser := range parsers {
					if err := parser.DecodeLayers(data, &decoded); err != nil {
						continue
					}
					hasTransport := false
					for _, layerType := range decoded {
						if layerType == layers.LayerTypeTCP || layerType == layers.LayerTypeUDP {
							hasTransport = true
							break
						}
					}
					if !hasTransport {
						continue
					}
					// tcp/udp are reused across packets by the parser and absent
					// layers keep their previous value; forward only the transport
					// layer actually present in this packet so the callback can't
					// match on a stale port from an earlier packet.
					var srcIP4, srcIP6 string
					var tcpForCb layers.TCP
					var udpForCb layers.UDP
					for _, layerType := range decoded {
						switch layerType {
						case layers.LayerTypeIPv4:
							srcIP4 = ToString(ip4.SrcIP)
						case layers.LayerTypeIPv6:
							srcIP6 = ToString(ip6.SrcIP)
						case layers.LayerTypeTCP:
							tcpForCb = tcp
						case layers.LayerTypeUDP:
							udpForCb = udp
						}
					}
					transportReaderCallback(tcpForCb, udpForCb, srcIP4, srcIP6)
					break
				}
			}
		}(handler)
	}

	// Ethernet Readers
	for _, handler := range handlers.EthernetActive {
		wgread.Add(1)
		go func(handler *pcap.Handle) {
			defer wgread.Done()

			var (
				eth layers.Ethernet
				arp layers.ARP
			)

			parser4 := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &arp)
			parser4.IgnoreUnsupported = true
			var parsers []*gopacket.DecodingLayerParser
			parsers = append(parsers, parser4)

			decoded := []gopacket.LayerType{}

			packetSource := gopacket.NewPacketSource(handler, handler.LinkType())
			packetSource.DecodeOptions = gopacket.DecodeOptions{
				Lazy:   true,
				NoCopy: true,
			}
			for packet := range packetSource.Packets() {
				data := packet.Data()
				for _, parser := range parsers {
					err := parser.DecodeLayers(data, &decoded)
					if err != nil {
						continue
					}
					for _, layerType := range decoded {
						if layerType == layers.LayerTypeARP {
							// check if the packet was sent out
							isReply := arp.Operation == layers.ARPReply
							var sourceMacIsInterfaceMac bool
							if networkInterface != nil {
								sourceMacIsInterfaceMac = bytes.Equal([]byte(networkInterface.HardwareAddr), arp.SourceHwAddress)
							}
							isOutgoingPacket := !isReply || sourceMacIsInterfaceMac
							if isOutgoingPacket {
								continue
							}
							srcIP4 := net.IP(arp.SourceProtAddress)
							srcMAC := net.HardwareAddr(arp.SourceHwAddress).String()

							dispatchHostDiscovery(&PkgResult{ipv4: ToString(srcIP4), mac: srcMAC})
						}
					}
				}
			}
		}(handler)
	}

	wgread.Wait()
}

// CleanupHandlers for all interfaces
func CleanupHandlersUnix() {
	allActive := append(handlers.TransportActive, handlers.EthernetActive...)
	allActive = append(allActive, handlers.LoopbackHandlers...)
	for _, handler := range allActive {
		handler.Close()
	}
	allInactive := append(handlers.TransportInactive, handlers.EthernetInactive...)
	for _, inactiveHandler := range allInactive {
		inactiveHandler.CleanUp()
	}
}

func SetupHandlers() error {
	if NetworkInterface != "" {
		return SetupHandler(NetworkInterface)
	}

	// macOS non-root using BPF permissions (ChmodBPF / access_bpf):
	// only 4 /dev/bpf* devices are accessible, so opening capture handles on
	// every up interface (each requiring two handles) exhausts them and the
	// cleanup path tears down the working handles. Open just the interface
	// selected by the default route; fall back to the first up non-loopback
	// interface with a hardware address.
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		var picked *net.Interface
		if PkgRouter != nil {
			if itf, _, _, err := PkgRouter.Route(net.IPv4(1, 1, 1, 1)); err == nil && itf != nil {
				picked = itf
			}
		}
		if picked == nil {
			itfs, err := net.Interfaces()
			if err != nil {
				return err
			}
			for i := range itfs {
				itf := itfs[i]
				if itf.Flags&net.FlagUp == 0 || itf.Flags&net.FlagLoopback != 0 || len(itf.HardwareAddr) == 0 {
					continue
				}
				picked = &itf
				break
			}
		}
		if picked == nil {
			return errors.New("no usable network interface found")
		}
		return SetupHandler(picked.Name)
	}

	// listen on all interfaces manually
	// unfortunately s.SetupHandler("any") causes ip4 to be ignored
	itfs, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, itf := range itfs {
		isInterfaceDown := itf.Flags&net.FlagUp == 0
		if isInterfaceDown {
			continue
		}
		if err := SetupHandler(itf.Name); err != nil {
			gologger.Warning().Msgf("Error on interface %s: %s", itf.Name, err)
		}
	}

	return nil
}

func SetupHandler(interfaceName string) error {
	// Port-independent capture. Handlers are created on demand, so their source
	// ports cannot be baked into the filter (and runtime SetBPFFilter is not
	// safe against the live reader). Capture inbound TCP that carries ACK or
	// RST - SYN-ACK for open ports, RST/RST-ACK for closed ports and TCP host
	// discovery - plus UDP, while excluding our own outgoing pure-SYN probes.
	// The reader still routes each packet to the owning handler by destination
	// port, so any number of handlers share this one filter.
	// tcp[tcpflags] is an IPv4-only BPF accessor (classic BPF cannot walk the
	// IPv6 extension-header chain), so the flag test is scoped to ip and IPv6
	// TCP replies are captured with a plain "ip6 and tcp". Outgoing pure-SYN
	// probes still get filtered: for IPv4 by the flag mask, and for IPv6 by the
	// reader, which only acts on SYN-ACKs whose dst port is a live handler port.
	bpfFilter := "(ip and tcp and (tcp[tcpflags] & (tcp-ack|tcp-rst) != 0)) or (ip6 and tcp) or udp"
	err := SetupHandlerUnix(interfaceName, bpfFilter, protocol.TCP)
	if err != nil {
		return err
	}
	// macOS non-root BPF mode: the ARP capture handle is only needed for ARP
	// ping host discovery, and opening it costs another scarce /dev/bpf* device.
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		return nil
	}
	// arp filter should be improved with source mac
	// https://stackoverflow.com/questions/40196549/bpf-expression-to-capture-only-arp-reply-packets
	// (arp[6:2] = 2) and dst host host and ether dst mac
	bpfFilter = "arp"
	err = SetupHandlerUnix(interfaceName, bpfFilter, protocol.ARP)
	if err != nil {
		return err
	}

	return nil
}

// ACKPort sends an ACK packet to a port
func ACKPort(listenHandler *ListenHandler, dstIP string, port int, timeout time.Duration) (bool, error) {
	conn, err := net.ListenPacket("ip4:tcp", "0.0.0.0")
	if err != nil {
		return false, err
	}
	defer func() {
		_ = conn.Close()
	}()

	rawPort, err := freeport.GetFreeTCPPort("")
	if err != nil {
		return false, err
	}

	// Construct all the network layers we need.
	ip4 := layers.IPv4{
		DstIP:    net.ParseIP(dstIP),
		Version:  4,
		TTL:      255,
		Protocol: layers.IPProtocolTCP,
	}

	_, _, sourceIP, err := PkgRouter.Route(ip4.DstIP)
	if err != nil {
		return false, err
	}

	if listenHandler.SourceIp4 != nil {
		ip4.SrcIP = listenHandler.SourceIp4
	} else {
		ip4.SrcIP = sourceIP
	}

	tcpOption := layers.TCPOption{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   []byte{0x12, 0x34},
	}

	tcp := layers.TCP{
		SrcPort: layers.TCPPort(rawPort.Port),
		DstPort: layers.TCPPort(port),
		ACK:     true,
		Window:  1024,
		Seq:     tcpsequencer.Next(),
		Options: []layers.TCPOption{tcpOption},
	}

	err = tcp.SetNetworkLayerForChecksum(&ip4)
	if err != nil {
		return false, err
	}

	err = sendWithConn(dstIP, conn, &tcp)
	if err != nil {
		return false, err
	}

	data := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(data)
		if err != nil {
			break
		}

		// not matching ip
		if addr.String() != dstIP {
			gologger.Debug().Msgf("Discarding TCP packet from non target ip %s for %s\n", dstIP, addr.String())
			continue
		}

		packet := gopacket.NewPacket(data[:n], layers.LayerTypeTCP, gopacket.Default)
		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp, ok := tcpLayer.(*layers.TCP)
			if !ok {
				continue
			}
			// We consider only incoming packets
			if tcp.DstPort != layers.TCPPort(rawPort.Port) {
				gologger.Debug().Msgf("Discarding TCP packet from %s:%d not matching %s:%d port\n", addr.String(), tcp.DstPort, dstIP, rawPort.Port)
				continue
			} else if tcp.RST {
				gologger.Debug().Msgf("Accepting RST packet from %s:%d\n", addr.String(), tcp.DstPort)
				return true, nil
			}
		}
	}

	return false, nil
}
