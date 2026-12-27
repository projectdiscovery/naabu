package scan

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

const udpConnectTestTimeout = 500 * time.Millisecond

// udpResponder starts a UDP socket that answers every datagram with reply.
// An empty reply is sent as a zero-length datagram, which is what a service
// that echoes the default empty probe returns.
func udpResponder(t *testing.T, reply []byte) int {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			_, addr, readErr := conn.ReadFrom(buf)
			if readErr != nil {
				return
			}
			// A failed reply for one probe (e.g. a datagram over the local MTU)
			// must not stop the responder: the next test case needs it.
			_, _ = conn.WriteTo(reply, addr)
		}
	}()

	return conn.LocalAddr().(*net.UDPAddr).Port
}

// A UDP service that answers the empty default probe with an empty datagram is
// open. The connect path used to count bytes and keep reading for a second
// datagram, so the port was reported closed.
func TestConnectPortUDPAcceptsEmptyReply(t *testing.T) {
	udpPort := udpResponder(t, nil)

	s := &Scanner{timeout: udpConnectTestTimeout}
	p := &port.Port{Port: udpPort, Protocol: protocol.UDP}

	open, err := s.ConnectPort("127.0.0.1", "", p, udpConnectTestTimeout)
	require.NoError(t, err)
	require.True(t, open, "a port answering with an empty datagram is open")
}

// A reply that carries data keeps working, as before.
func TestConnectPortUDPAcceptsDataReply(t *testing.T) {
	udpPort := udpResponder(t, []byte("pong"))

	s := &Scanner{timeout: udpConnectTestTimeout}
	p := &port.Port{Port: udpPort, Protocol: protocol.UDP}

	open, err := s.ConnectPort("127.0.0.1", "", p, udpConnectTestTimeout)
	require.NoError(t, err)
	require.True(t, open)
}

// A bound socket that never answers is closed, and the silence is a negative
// result rather than an error the caller has to swallow.
func TestConnectPortUDPSilentPortIsClosed(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	s := &Scanner{timeout: udpConnectTestTimeout}
	p := &port.Port{Port: conn.LocalAddr().(*net.UDPAddr).Port, Protocol: protocol.UDP}

	open, err := s.ConnectPort("127.0.0.1", "", p, udpConnectTestTimeout)
	require.NoError(t, err)
	require.False(t, open)
}

// A closed UDP port answers the probe with an ICMP port-unreachable, which the
// connected socket reports as a refusal.
func TestConnectPortUDPClosedPortIsClosed(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := conn.LocalAddr().(*net.UDPAddr).Port
	require.NoError(t, conn.Close())

	s := &Scanner{timeout: udpConnectTestTimeout}
	p := &port.Port{Port: closedPort, Protocol: protocol.UDP}

	open, err := s.ConnectPort("127.0.0.1", "", p, udpConnectTestTimeout)
	require.NoError(t, err)
	require.False(t, open)
}

// With -proxy set a UDP probe must not leave the host from its own address:
// the socks5 dialer carries only tcp, so the probe fails before it is sent and
// the target never sees the scanner's address.
func TestConnectPortUDPNotSentDirectlyWithProxySet(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	got := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 2048)
		if _, _, readErr := conn.ReadFrom(buf); readErr == nil {
			got <- struct{}{}
		}
	}()

	dialer, err := proxy.SOCKS5("tcp", "127.0.0.1:1", nil, proxy.Direct)
	require.NoError(t, err)

	s := &Scanner{timeout: udpConnectTestTimeout, proxyDialer: dialer}
	p := &port.Port{Port: conn.LocalAddr().(*net.UDPAddr).Port, Protocol: protocol.UDP}

	open, err := s.ConnectPort("127.0.0.1", "", p, udpConnectTestTimeout)
	require.Error(t, err)
	require.False(t, open)
	select {
	case <-got:
		t.Fatal("a UDP probe bypassed the proxy and reached the target directly")
	case <-time.After(udpConnectTestTimeout):
	}
}

// A reply larger than the read buffer is still a reply: windows reports it as a
// message-too-long error and unix truncates it without one. Either way the port
// answered.
func TestConnectPortUDPAcceptsOversizedReply(t *testing.T) {
	udpPort := udpResponder(t, bytes.Repeat([]byte("x"), udpProbeReadSize+512))

	s := &Scanner{timeout: udpConnectTestTimeout}
	p := &port.Port{Port: udpPort, Protocol: protocol.UDP}

	open, err := s.ConnectPort("127.0.0.1", "", p, udpConnectTestTimeout)
	require.NoError(t, err)
	require.True(t, open)
}
