package runner

import (
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/prediction"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
)

// A port list can carry the same port number for tcp and udp (-p 8080,u:8080).
// The queue's position map keyed by port number alone makes the second push
// overwrite the first entry, so boostCorrelated fixes the heap at the wrong
// slot and correlated ports stop surfacing first.
func TestPortQueueBoostWithDuplicatePortNumbers(t *testing.T) {
	model := prediction.NewModel()
	model.Train(map[string][]int{"host": {23, 8080}}) // corr 23 -> 8080 = 1.0

	pq := newPortQueue([]*port.Port{
		{Port: 23, Protocol: protocol.TCP},
		{Port: 8080, Protocol: protocol.TCP},
		{Port: 8080, Protocol: protocol.UDP},
	}, model, nil, 0.2)

	pq.boostCorrelated(23, model, 0.2)

	// Both 8080 variants (priority 1.0 after the boost) must pop before 23
	// (popularity rank 2 -> priority 0.5).
	for i := 0; i < 2; i++ {
		p, ok := pq.pop()
		if !ok {
			t.Fatalf("pop %d: queue empty", i)
		}
		if p.Port != 8080 {
			t.Fatalf("pop %d: got port %d, want 8080 (boosted)", i, p.Port)
		}
	}
	p, ok := pq.pop()
	if !ok || p.Port != 23 {
		t.Fatalf("last pop: got %v (ok=%v), want port 23", p, ok)
	}
}
