package result

import (
	"fmt"
	"slices"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
)

// The result map is keyed by "number/protocol" (see portIdentity), but
// GetHostCountForPort looked up the bare number, so it never matched and
// always returned 0.
func TestGetHostCountForPortMatchesStoredPorts(t *testing.T) {
	res := NewResult()
	res.AddPort("1.2.3.4", &port.Port{Port: 80, Protocol: protocol.TCP})
	res.AddPort("5.6.7.8", &port.Port{Port: 80, Protocol: protocol.UDP})
	res.AddPort("9.10.11.12", &port.Port{Port: 443, Protocol: protocol.TCP})

	if got := res.GetHostCountForPort(80); got != 2 {
		t.Fatalf("GetHostCountForPort(80) = %d, want 2", got)
	}
	if got := res.GetHostCountForPort(443); got != 1 {
		t.Fatalf("GetHostCountForPort(443) = %d, want 1", got)
	}
	if got := res.GetHostCountForPort(22); got != 0 {
		t.Fatalf("GetHostCountForPort(22) = %d, want 0", got)
	}
}

// A port open over both tcp and udp is stored twice, once per protocol.
// GetHostPortsMap feeds the smart-scan model, so it must list each number
// once and must not count such a host as having two ports.
func TestGetHostPortsMapCollapsesProtocols(t *testing.T) {
	res := NewResult()
	res.AddPort("1.2.3.4", &port.Port{Port: 53, Protocol: protocol.TCP})
	res.AddPort("1.2.3.4", &port.Port{Port: 53, Protocol: protocol.UDP})
	res.AddPort("5.6.7.8", &port.Port{Port: 53, Protocol: protocol.TCP})
	res.AddPort("5.6.7.8", &port.Port{Port: 53, Protocol: protocol.UDP})
	res.AddPort("5.6.7.8", &port.Port{Port: 80, Protocol: protocol.TCP})

	got := res.GetHostPortsMap()
	if ports, ok := got["1.2.3.4"]; ok {
		t.Fatalf("host with only port 53 (tcp and udp) should be skipped, got %v", ports)
	}
	ports := append([]int(nil), got["5.6.7.8"]...)
	slices.Sort(ports)
	if !slices.Equal(ports, []int{53, 80}) {
		t.Fatalf("GetHostPortsMap()[5.6.7.8] = %v, want [53 80]", ports)
	}
}

// Hosts with fewer than two stored ports are skipped by GetHostPortsMap.
// Skip them before building the per-host deduplication map and slice.
func TestGetHostPortsMapSkipsSinglePortHostsBeforeAllocating(t *testing.T) {
	res := NewResult()
	for i := 0; i < 100; i++ {
		res.AddPort(fmt.Sprintf("10.0.0.%d", i+1), &port.Port{Port: 80, Protocol: protocol.TCP})
	}

	allocs := testing.AllocsPerRun(10, func() {
		_ = res.GetHostPortsMap()
	})
	if allocs > 25 {
		t.Fatalf("GetHostPortsMap allocated %v times for 100 single-port hosts", allocs)
	}
}
