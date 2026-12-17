package scan

import (
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
)

// A connect scan from a configured source ip must work for UDP ports and for
// targets of either address family.
func TestConnectPortWithSourceIP(t *testing.T) {
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = u.Close() }()
	go func() {
		b := make([]byte, 100)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = u.WriteTo(b[:n], a)
		}
	}()
	l6, err6 := net.Listen("tcp", "[::1]:0")
	if err6 == nil {
		defer func() { _ = l6.Close() }()
	}

	s := &Scanner{ListenHandler: &ListenHandler{SourceIp4: net.ParseIP("127.0.0.1")}}
	udpPort := &port.Port{Port: u.LocalAddr().(*net.UDPAddr).Port, Protocol: protocol.UDP}
	if open, err := s.ConnectPort("127.0.0.1", "x", udpPort, time.Second); err != nil || !open {
		t.Fatalf("udp connect scan with a source ip: open=%v err=%v", open, err)
	}
	if err6 != nil {
		t.Skip("no ipv6 loopback")
	}
	p6 := &port.Port{Port: l6.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP}
	// the source ip is ipv4, so an ipv6 target is dialed without it
	if open, err := s.ConnectPort("::1", "", p6, time.Second); err != nil || !open {
		t.Fatalf("ipv6 target with an ipv4 source ip: open=%v err=%v", open, err)
	}
}

// A SYN scan can use a source address this host does not own. Verification
// used to dial directly without binding that source, and must keep working.
func TestConnectVerifyWithNonLocalSourceIP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	s := &Scanner{
		timeout:       time.Second,
		ListenHandler: &ListenHandler{SourceIp4: net.ParseIP("192.0.2.123")},
	}
	ports := []*port.Port{{Port: l.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP}}
	verified := s.ConnectVerify("127.0.0.1", ports)
	if len(verified) != len(ports) {
		t.Fatalf("a port was dropped when the source ip is not local: got %v", verified)
	}
}
