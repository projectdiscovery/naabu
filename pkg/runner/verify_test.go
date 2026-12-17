package runner

import (
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result/confidence"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/stretchr/testify/require"
)

// TestConnectVerificationBoundedAndVerifies ensures the verification pass keeps
// verifying open ports correctly after switching to a bounded sizedwaitgroup
// (so concurrent dials are capped at the scan rate instead of one goroutine per
// host).
func TestConnectVerificationBoundedAndVerifies(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	// grab a port and immediately release it so dials are refused
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	require.NoError(t, closedLn.Close())

	scanner, err := scan.NewScanner(&scan.Options{})
	require.NoError(t, err)

	openP := &port.Port{Port: openPort, Protocol: protocol.TCP}
	closedP := &port.Port{Port: closedPort, Protocol: protocol.TCP}
	scanner.ScanResults.AddPort("127.0.0.1", openP)
	scanner.ScanResults.AddPort("127.0.0.1", closedP)

	r := &Runner{scanner: scanner, options: &Options{Rate: 10}}
	r.ConnectVerification()

	require.True(t, scanner.ScanResults.IPHasPort("127.0.0.1", openP), "open port must survive verification")
	require.False(t, scanner.ScanResults.IPHasPort("127.0.0.1", closedP), "closed port must be dropped by verification")
}

func TestConnectVerificationKeepsCappedHosts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	scanner, err := scan.NewScanner(&scan.Options{})
	require.NoError(t, err)

	openP := &port.Port{Port: ln.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP}
	scanner.ScanResults.AddPort("127.0.0.1", openP)
	scanner.ScanResults.AddSkipped("127.0.0.1")

	r := &Runner{scanner: scanner, options: &Options{Rate: 10}}
	r.ConnectVerification()

	require.True(t, scanner.ScanResults.IPHasPort("127.0.0.1", openP),
		"a capped host must be verified rather than erased")
	hostResult := <-scanner.ScanResults.GetIPsPorts()
	require.Equal(t, confidence.Low, hostResult.Confidence,
		"verification must preserve the signal that the scan was truncated")
}

func TestConnectVerificationKeepsClosedPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	scanner, err := scan.NewScanner(&scan.Options{})
	require.NoError(t, err)

	openP := &port.Port{Port: ln.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP}
	scanner.ScanResults.AddPort("127.0.0.1", openP)
	// a closed port on a host with open ports, and a host with only closed ports
	scanner.ScanResults.AddClosedPort("127.0.0.1", &port.Port{Port: 1, Protocol: protocol.TCP})
	scanner.ScanResults.AddClosedPort("127.0.0.2", &port.Port{Port: 2, Protocol: protocol.TCP})

	r := &Runner{scanner: scanner, options: &Options{Rate: 10}}
	r.ConnectVerification()

	require.True(t, scanner.ScanResults.IPHasPort("127.0.0.1", openP))
	closed := scanner.ScanResults.GetClosedPorts()
	require.Len(t, closed["127.0.0.1"], 1, "-verify must not drop the closed ports of a host")
	require.Len(t, closed["127.0.0.2"], 1, "-verify must keep hosts that only had closed ports")
}

func TestConnectVerificationPacesEachPort(t *testing.T) {
	scanner, err := scan.NewScanner(&scan.Options{})
	require.NoError(t, err)

	var ports []*port.Port
	for i := 0; i < 3; i++ {
		ln, listenErr := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, listenErr)
		defer func() { _ = ln.Close() }()
		go func(l net.Listener) {
			for {
				conn, acceptErr := l.Accept()
				if acceptErr != nil {
					return
				}
				_ = conn.Close()
			}
		}(ln)
		p := &port.Port{Port: ln.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP}
		ports = append(ports, p)
		scanner.ScanResults.AddPort("127.0.0.1", p)
	}

	r := &Runner{scanner: scanner, options: &Options{Rate: 2}}
	start := time.Now()
	r.ConnectVerification()
	elapsed := time.Since(start)
	// A rate of 2 allows two of the three port dials at once and paces the
	// third to the next second.
	require.GreaterOrEqual(t, elapsed, 500*time.Millisecond,
		"verification did not pace each port against -rate")
	require.Equal(t, len(ports), scanner.ScanResults.GetPortCount("127.0.0.1"))
}
