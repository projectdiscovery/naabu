package runner

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/require"
)

// -sD was documented as service discovery and read by nothing, so the flag did
// nothing at all. It names the port now, in every output format, because the
// name is set on the port before any writer sees it.
func TestServiceDiscoveryNamesPorts(t *testing.T) {
	r := newConnectRunner(t)
	r.options.ServiceDiscovery = true

	ports := []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
		{Port: 443, Protocol: protocol.TCP},
		{Port: 123, Protocol: protocol.UDP},
		{Port: 64999, Protocol: protocol.TCP},
	}
	r.namePorts(ports)

	require.Equal(t, "http", ports[0].Service.Name)
	require.Equal(t, "https", ports[1].Service.Name)
	require.Equal(t, "ntp", ports[2].Service.Name)
	require.Nil(t, ports[3].Service, "a port with no agreed name keeps none")
}

func TestServiceDiscoveryOffLeavesPortsAlone(t *testing.T) {
	r := newConnectRunner(t)
	ports := []*port.Port{{Port: 80, Protocol: protocol.TCP}}

	r.namePorts(ports)

	require.Nil(t, ports[0].Service)
}

// -sV says what is really listening; -sD only fills what -sV did not name.
func TestServiceDiscoveryKeepsIdentifiedService(t *testing.T) {
	r := newConnectRunner(t)
	r.options.ServiceDiscovery = true

	ports := []*port.Port{{
		Port:     80,
		Protocol: protocol.TCP,
		Service:  &port.Service{Name: "nginx", Product: "nginx", Version: "1.25"},
	}}
	r.namePorts(ports)

	require.Equal(t, "nginx", ports[0].Service.Name, "an identified service is not replaced")
	require.Equal(t, "1.25", ports[0].Service.Version)
}

func TestServiceDiscoveryIsProtocolAware(t *testing.T) {
	require.Equal(t, "domain", serviceName(&port.Port{Port: 53, Protocol: protocol.TCP}))
	require.Equal(t, "domain", serviceName(&port.Port{Port: 53, Protocol: protocol.UDP}))
	require.Equal(t, "", serviceName(&port.Port{Port: 67, Protocol: protocol.TCP}), "dhcps is a udp name")
	require.Equal(t, "dhcps", serviceName(&port.Port{Port: 67, Protocol: protocol.UDP}))
	require.Equal(t, "", serviceName(nil))
}

// The flag has to reach the output, not just the port struct: a real scan writes
// the name in every format the same way it writes the port.
func TestServiceDiscoveryReachesTheOutputFile(t *testing.T) {
	// A port the table knows, so the name has something to come from. A few
	// candidates, because a developer machine may have one of them in use.
	var listener net.Listener
	var err error
	for _, candidate := range []string{"127.0.0.1:6379", "127.0.0.1:8080", "127.0.0.1:5432"} {
		if listener, err = net.Listen("tcp", candidate); err == nil {
			break
		}
	}
	if listener == nil {
		t.Skipf("no known service port is free: %s", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, portStr, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	wantName := serviceName(&port.Port{Port: atoiOrZero(portStr), Protocol: protocol.TCP})
	require.NotEmpty(t, wantName, "the chosen port must be one the table names")

	output := filepath.Join(t.TempDir(), "out.json")
	r, err := NewRunner(&Options{
		Host:             []string{"127.0.0.1"},
		Ports:            portStr,
		ScanType:         ConnectScan,
		Rate:             100,
		Retries:          1,
		Timeout:          500 * time.Millisecond,
		JSON:             true,
		Output:           output,
		ServiceDiscovery: true,
	})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	require.NoError(t, r.RunEnumeration(context.Background()))

	written, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Contains(t, string(written), `"name":"`+wantName+`"`, "the port name is written as a service")
}

func atoiOrZero(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// A raw SYN response, a passive source and an explicit host:port target each
// hand the runner a port the scanner's list does not hold, so naming that list
// in NewRunner left those results unnamed. The runner names them as they arrive.
func TestServiceDiscoveryNamesResultOwnedPorts(t *testing.T) {
	r := newConnectRunner(t)
	r.options.ServiceDiscovery = true

	shared := &port.Port{Port: 80, Protocol: protocol.TCP}
	r.namePorts([]*port.Port{shared})
	require.Equal(t, "http", shared.Service.Name)

	fresh := &port.Port{Port: 22, Protocol: protocol.TCP}
	r.nameResultPorts([]*port.Port{shared, fresh, nil})

	require.Equal(t, "ssh", fresh.Service.Name, "a port the result owns is named as it arrives")
	require.Equal(t, "http", shared.Service.Name)

	unnamed := &port.Port{Port: 64999, Protocol: protocol.TCP}
	r.nameResultPorts([]*port.Port{unnamed})
	require.Nil(t, unnamed.Service)
}
