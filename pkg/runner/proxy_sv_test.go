package runner

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type recordingDialer struct {
	called   atomic.Int32
	lastAddr string
}

func (d *recordingDialer) Dial(network, addr string) (net.Conn, error) {
	d.called.Add(1)
	d.lastAddr = addr
	return nil, net.ErrClosed
}

// TestNewSOCKS5ProxyDialerServiceNamePort verifies that service-name ports like
// "127.0.0.1:socks" (which net/url.Parse rejects) still build a SOCKS5 dialer
// instead of failing and letting -sV fall back to direct connections.
func TestNewSOCKS5ProxyDialerServiceNamePort(t *testing.T) {
	for _, tc := range []struct {
		name      string
		proxyVal  string
		proxyAuth string
		wantAddr  string
	}{
		{name: "bare service port", proxyVal: "127.0.0.1:socks", wantAddr: "127.0.0.1:socks"},
		{name: "socks5 url with query and fragment", proxyVal: "socks5://127.0.0.1:1080?foo=bar#frag", wantAddr: "127.0.0.1:1080"},
		{name: "socks5 url ipv6 zone", proxyVal: "socks5://[fe80::1%25eth0]:1080", wantAddr: "[fe80::1%eth0]:1080"},
		{name: "socks5h url numeric port", proxyVal: "socks5h://user:pass@127.0.0.1:1080", wantAddr: "127.0.0.1:1080"},
		{name: "bare numeric with auth", proxyVal: "127.0.0.1:1080", proxyAuth: "u:p", wantAddr: "127.0.0.1:1080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingDialer{}
			dialer, err := newSOCKS5ProxyDialer(tc.proxyVal, tc.proxyAuth, rec)
			require.NoError(t, err)
			require.NotNil(t, dialer)

			_, _ = dialer.Dial("tcp", "192.0.2.1:22")
			require.Equal(t, int32(1), rec.called.Load(), "dial must go through the proxy forwarder, not direct")
			require.Equal(t, tc.wantAddr, rec.lastAddr)
		})
	}
}

// TestNewSOCKS5ProxyDialerRejectsUnsupportedScheme verifies non-SOCKS5 schemes
// and URL-form service-name ports fail closed rather than silently producing a
// direct dialer.
func TestNewSOCKS5ProxyDialerRejectsUnsupportedScheme(t *testing.T) {
	for _, proxyVal := range []string{
		"http://127.0.0.1:8080",
		"socks5://127.0.0.1:socks",
	} {
		rec := &recordingDialer{}
		_, err := newSOCKS5ProxyDialer(proxyVal, "", rec)
		require.Error(t, err, "expected error for %q", proxyVal)
		require.Equal(t, int32(0), rec.called.Load())
	}
}

func TestNewSOCKS5ProxyDialerDoesNotLeakCredentials(t *testing.T) {
	rec := &recordingDialer{}
	const secret = "p+assSecret123"
	_, err := newSOCKS5ProxyDialer("socks5://user+name:"+secret+"@127.0.0.1", "", rec)
	require.Error(t, err)
	require.NotContains(t, err.Error(), secret)
}

// TestServiceVersionProxyServicePortNeverDialsDirect ensures that configuring
// -proxy with a service-name port routes fingerprint probes through the proxy
// dialer rather than dialing the target directly.
func TestServiceVersionProxyServicePortNeverDialsDirect(t *testing.T) {
	// Start a local target that fails the test if connected directly.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = target.Close() }()

	var directHits atomic.Int32
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			directHits.Add(1)
			_ = c.Close()
		}
	}()

	dialer, err := newSOCKS5ProxyDialer("127.0.0.1:socks", "", &net.Dialer{Timeout: 200 * time.Millisecond})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = dialer.(interface {
		DialContext(context.Context, string, string) (net.Conn, error)
	}).DialContext(ctx, "tcp", target.Addr().String())

	require.Equal(t, int32(0), directHits.Load(), "target must not receive a direct connection")
}
