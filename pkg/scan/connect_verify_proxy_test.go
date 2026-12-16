package scan

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	socks5 "github.com/armon/go-socks5"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

// -verify re-dials the ports the scan reported, so it has to leave through the
// same transport: with a proxy configured the re-check must reach the target
// through it instead of opening a direct connection the scan never made.
func TestConnectVerifyThroughProxy(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = target.Close() }()
	go func() {
		for {
			conn, acceptErr := target.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	// The proxy forwards every request to the local listener, so only a probe
	// that really goes through it can see the target port as open. 192.0.2.1
	// cannot be dialed directly.
	var (
		mu     sync.Mutex
		dialed int
	)
	server, err := socks5.New(&socks5.Config{
		Dial: func(_ context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			dialed++
			mu.Unlock()
			return net.Dial(network, target.Addr().String())
		},
	})
	require.NoError(t, err)
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = proxyListener.Close() }()
	go func() { _ = server.Serve(proxyListener) }()

	dialer, err := proxy.SOCKS5("tcp", proxyListener.Addr().String(), nil, proxy.Direct)
	require.NoError(t, err)

	s := &Scanner{timeout: time.Second, proxyDialer: dialer}
	ports := []*port.Port{{Port: target.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP}}
	verified := s.ConnectVerify("192.0.2.1", ports)

	mu.Lock()
	proxied := dialed
	mu.Unlock()
	require.Equal(t, 1, proxied, "verification did not go through the proxy")
	require.Equal(t, ports, verified, "a port reachable through the proxy was dropped by -verify")
}

func TestConnectVerifyUDPWithProxyKeepsPort(t *testing.T) {
	target, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = target.Close() }()

	// The socks5 dialer accepts only the tcp networks and rejects "udp" with
	// network not implemented. UDP verification has to keep its direct probe
	// so those ports are not dropped when a proxy is configured.
	dialer, err := proxy.SOCKS5("tcp", "127.0.0.1:1", nil, proxy.Direct)
	require.NoError(t, err)

	s := &Scanner{timeout: time.Second, proxyDialer: dialer}
	ports := []*port.Port{{Port: target.LocalAddr().(*net.UDPAddr).Port, Protocol: protocol.UDP}}
	verified := s.ConnectVerify("127.0.0.1", ports)
	require.Equal(t, ports, verified, "a UDP port was dropped by -verify when a proxy is set")
}
