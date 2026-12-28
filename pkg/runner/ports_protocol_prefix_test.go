package runner

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
)

func TestParsePortsNmapProtocolPrefix(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"u:53", []string{"53/udp"}},
		{"U:53", []string{"53/udp"}},
		{"U:53-55", []string{"53/udp", "54/udp", "55/udp"}},
		{"80,U:53,T:443", []string{"80/tcp", "53/udp", "443/tcp"}},
		{"T:80", []string{"80/tcp"}},
		{"t:80-81", []string{"80/tcp", "81/tcp"}},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			ports, err := parsePortsList(tt.input)
			if err != nil {
				t.Fatalf("parsePortsList(%q) returned error: %s", tt.input, err)
			}
			var got []string
			for _, p := range ports {
				proto := "tcp"
				if p.Protocol == protocol.UDP {
					proto = "udp"
				}
				got = append(got, fmt.Sprintf("%d/%s", p.Port, proto))
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Fatalf("parsePortsList(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}

	for _, bad := range []string{"U:0", "T:70000", "x:80", "U:"} {
		if _, err := parsePortsList(bad); err == nil {
			t.Errorf("parsePortsList(%q) succeeded, want error", bad)
		}
	}
}
