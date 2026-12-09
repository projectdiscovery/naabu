package result

import (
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
