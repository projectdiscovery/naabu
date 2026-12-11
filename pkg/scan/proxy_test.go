package scan

import (
	"net"
	"testing"
	"time"

	"github.com/armon/go-socks5"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
)

// The connect scan has to reach the target through a -proxy value given as a
// URL. The DNS-over-SOCKS5 and -sV dialers accept that form, so a connect scan
// that only understands host:port probes nothing and reports every port as
// closed.
func TestConnectPortThroughProxyURL(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyListener.Close() }()
	server, err := socks5.New(&socks5.Config{
		Credentials: socks5.StaticCredentials{"user": "pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(proxyListener) }()

	p := &port.Port{Port: target.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP}
	for _, tc := range []struct {
		name      string
		proxy     string
		proxyAuth string
	}{
		{name: "socks5 url", proxy: "socks5://" + proxyListener.Addr().String(), proxyAuth: "user:pass"},
		{name: "socks5h url", proxy: "socks5h://" + proxyListener.Addr().String(), proxyAuth: "user:pass"},
		{name: "bare host:port", proxy: proxyListener.Addr().String(), proxyAuth: "user:pass"},
		{name: "url embedded credentials", proxy: "socks5://user:pass@" + proxyListener.Addr().String()},
		{name: "proxy-auth overrides url credentials", proxy: "socks5://wrong:wrong@" + proxyListener.Addr().String(), proxyAuth: "user:pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scanner, err := NewScanner(&Options{
				Timeout:   time.Second,
				Proxy:     tc.proxy,
				ProxyAuth: tc.proxyAuth,
				ScanType:  TypeConnect,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = scanner.Close() })
			if open, err := scanner.ConnectPort("127.0.0.1", "", p, time.Second); err != nil || !open {
				t.Fatalf("connect scan through %s: open=%v err=%v", tc.name, open, err)
			}
		})
	}
}
