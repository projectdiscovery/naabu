package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/ratelimit"
	"github.com/remeh/sizedwaitgroup"
	"github.com/stretchr/testify/require"
)

func tcpPorts(nums ...int) []*port.Port {
	ports := make([]*port.Port, 0, len(nums))
	for _, n := range nums {
		ports = append(ports, &port.Port{Port: n, Protocol: protocol.TCP})
	}
	return ports
}

func portRange(from, to int) []int {
	var nums []int
	for n := from; n <= to; n++ {
		nums = append(nums, n)
	}
	return nums
}

func TestPortStatesCountsFiltered(t *testing.T) {
	runner := newConnectRunner(t)
	runner.options.PortState = true
	runner.scanFinished.Store(true)
	runner.scanner.Ports = append(tcpPorts(22, 80, 443, 8080), &port.Port{Port: 53, Protocol: protocol.UDP})
	runner.enableFilteredCount(nil)

	res := result.NewResult()
	res.AddPort("203.0.113.7", &port.Port{Port: 80, Protocol: protocol.TCP})
	res.AddClosedPort("203.0.113.7", &port.Port{Port: 22, Protocol: protocol.TCP})
	res.AddClosedPort("203.0.113.8", &port.Port{Port: 443, Protocol: protocol.TCP})
	res.AddPort("203.0.113.9", &port.Port{Port: 80, Protocol: protocol.TCP})
	res.AddSkipped("203.0.113.9")

	states := runner.portStates(res)
	require.Len(t, states.known, 3)
	require.Equal(t, 2, stateOf(t, states, "203.0.113.7").filtered, "4 tcp probes, 1 open, 1 closed")
	require.Len(t, stateOf(t, states, "203.0.113.7").closed, 1)
	require.Equal(t, 3, stateOf(t, states, "203.0.113.8").filtered)
	require.Equal(t, -1, stateOf(t, states, "203.0.113.9").filtered, "a -port-threshold host was not fully probed")
}

func TestPortStatesFilteredUnknown(t *testing.T) {
	for name, setup := range map[string]func(r *Runner){
		"smart scan":      func(r *Runner) { r.options.SmartScan = true; r.enableFilteredCount(nil) },
		"ip:port targets": func(r *Runner) { r.enableFilteredCount([]string{"203.0.113.7:80"}) },
		"shard":           func(r *Runner) { r.options.ShardTotal = 2; r.enableFilteredCount(nil) },
		"proxy":           func(r *Runner) { r.options.Proxy = "socks5://127.0.0.1:1080"; r.enableFilteredCount(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			runner := newConnectRunner(t)
			runner.options.PortState = true
			setup(runner)

			// A replay would add every probed target, so give it some.
			_, network, err := net.ParseCIDR("203.0.113.0/29")
			require.NoError(t, err)
			runner.scanTargets4 = []*net.IPNet{network}
			runner.scanFinished.Store(true)

			res := result.NewResult()
			res.AddPort("203.0.113.7", &port.Port{Port: 80, Protocol: protocol.TCP})
			res.AddClosedPort("203.0.113.8", &port.Port{Port: 22, Protocol: protocol.TCP})

			states := runner.portStates(res)
			require.Len(t, states.known, 1, "only hosts with closed ports are reported")
			require.Equal(t, -1, stateOf(t, states, "203.0.113.8").filtered)
		})
	}
}

func TestPortStatesOff(t *testing.T) {
	runner := newConnectRunner(t)
	res := result.NewResult()
	res.AddClosedPort("203.0.113.8", &port.Port{Port: 22, Protocol: protocol.TCP})
	require.Nil(t, runner.portStates(res))
}

func TestWriteNmapXMLPortStates(t *testing.T) {
	hosts := []nmapHostData{
		{ip: "203.0.113.7", ports: tcpPorts(80), closed: tcpPorts(22, 443), filtered: 997},
		{ip: "203.0.113.8", closed: tcpPorts(portRange(1, collapseThreshold+1)...)},
	}
	var buf bytes.Buffer
	start := time.Unix(1_700_000_000, 0)
	require.NoError(t, writeNmapXML(&buf, hosts, SynScan, start, start.Add(time.Second)))

	var run xmlRun
	require.NoError(t, xml.Unmarshal(buf.Bytes(), &run))
	require.Len(t, run.Hosts, 2)

	listed := run.Hosts[0].Ports
	require.Equal(t, []xmlExtraPorts{newXMLExtraPorts("filtered", "no-response", 997)}, listed.Extra)
	require.Len(t, listed.Ports, 3)
	require.Equal(t, xmlPortState{State: "closed", Reason: "reset"}, listed.Ports[0].State, "ports sort by number")
	require.Equal(t, "open", listed.Ports[1].State.State)
	require.Equal(t, "closed", listed.Ports[2].State.State)

	collapsed := run.Hosts[1]
	require.Equal(t, "reset", collapsed.Status.Reason)
	require.Empty(t, collapsed.Ports.Ports)
	require.Equal(t, []xmlExtraPorts{newXMLExtraPorts("closed", "reset", collapseThreshold+1)}, collapsed.Ports.Extra)
}

func TestWriteNmapXMLFilteredOnlyHostReason(t *testing.T) {
	hosts := []nmapHostData{{ip: "203.0.113.9", filtered: 2}}
	var buf bytes.Buffer
	start := time.Unix(1_700_000_000, 0)
	require.NoError(t, writeNmapXML(&buf, hosts, ConnectScan, start, start.Add(time.Second)))

	var run xmlRun
	require.NoError(t, xml.Unmarshal(buf.Bytes(), &run))
	require.Len(t, run.Hosts, 1)
	require.Equal(t, "no-response", run.Hosts[0].Status.Reason)
	require.Equal(t, []xmlExtraPorts{newXMLExtraPorts("filtered", "no-response", 2)}, run.Hosts[0].Ports.Extra)
}

func TestWriteGreppablePortStates(t *testing.T) {
	hosts := []nmapHostData{
		{ip: "203.0.113.7", ports: tcpPorts(80), closed: tcpPorts(22), filtered: 997},
		{ip: "203.0.113.8", closed: tcpPorts(portRange(1, collapseThreshold+1)...), filtered: 3},
		{ip: "203.0.113.9", closed: tcpPorts(portRange(1, collapseThreshold+1)...)},
	}
	var buf bytes.Buffer
	start := time.Unix(1_700_000_000, 0)
	require.NoError(t, writeGreppable(&buf, hosts, start, start.Add(time.Second)))

	out := buf.String()
	require.Contains(t, out, "Host: 203.0.113.7 (203.0.113.7)\tPorts: 22/closed/tcp/////, 80/open/tcp/////\tIgnored State: filtered (997)\n")
	require.Contains(t, out, "Host: 203.0.113.8 (203.0.113.8)\tPorts: 1/closed/tcp/////, ")
	require.Contains(t, out, "26/closed/tcp/////\tIgnored State: filtered (3)\n", "filtered keeps the one ignored state")
	require.Contains(t, out, "Host: 203.0.113.9 (203.0.113.9)\tPorts: \tIgnored State: closed (26)\n")
}

func TestOutputPortStatesJSON(t *testing.T) {
	runner := newConnectRunner(t)
	runner.options.PortState = true
	runner.options.JSON = true
	runner.options.DisableStdout = true

	file, err := os.Create(filepath.Join(t.TempDir(), "out.json"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })

	header := true
	states := &portStatesView{known: map[string]hostPortStates{"203.0.113.8": {closed: tcpPorts(22, 23), filtered: 5}}}
	runner.outputPortStates(states, file, &header, &header)

	data, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 2)
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &record))
	require.Equal(t, "closed", record["state"])
	require.EqualValues(t, 22, record["port"])
	require.Equal(t, "203.0.113.8", record["ip"])
}

func TestHandleHostPortClosed(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedAddr := l.Addr().(*net.TCPAddr)
	require.NoError(t, l.Close())

	for name, proxy := range map[string]string{"direct": "", "proxy refused": closedAddr.String()} {
		t.Run(name, func(t *testing.T) {
			options := &Options{Host: []string{"127.0.0.1"}, Ports: "80", ScanType: ConnectScan, IPVersion: []string{"4"}, PortState: true, Proxy: proxy}
			runner, err := NewRunner(options)
			require.NoError(t, err)
			t.Cleanup(func() { _ = runner.Close() })
			runner.limiter = ratelimit.NewUnlimited(context.Background())
			runner.wgscan = sizedwaitgroup.New(1)

			runner.wgscan.Add()
			runner.handleHostPort(context.Background(), "127.0.0.1", "", &port.Port{Port: closedAddr.Port, Protocol: protocol.TCP})

			closed := runner.scanner.ScanResults.GetClosedPorts()
			if proxy == "" {
				require.Len(t, closed["127.0.0.1"], 1)
			} else {
				require.Empty(t, closed, "the proxy refused, not the target")
			}
		})
	}
}

// stateOf returns one host's port states from the view, failing when the host is
// not reported at all.
func stateOf(t *testing.T, states *portStatesView, ip string) hostPortStates {
	t.Helper()
	s, ok := states.state(ip)
	require.True(t, ok, "host %s is in the -port-state view", ip)
	return s
}
