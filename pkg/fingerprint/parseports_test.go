package fingerprint

import "testing"

func TestParsePortsEnforcesValidTCPUDPBounds(t *testing.T) {
	ps := parsePorts("0,80,443,65536,-5,100-99,1-70000,8000-8002")
	if ps.Len() != 5 {
		t.Fatalf("expected 5 valid ports (80,443,8000,8001,8002), got %d: %v", ps.Len(), ps.ports)
	}
	for _, want := range []int{80, 443, 8000, 8001, 8002} {
		if !ps.Contains(want) {
			t.Fatalf("missing expected port %d", want)
		}
	}
}
