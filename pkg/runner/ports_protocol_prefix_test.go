package runner

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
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
		// Uppercase prefixes carry across later unprefixed segments.
		{"U:53,111", []string{"53/udp", "111/udp"}},
		{"U:53,111,137", []string{"53/udp", "111/udp", "137/udp"}},
		{"U:53-55,67", []string{"53/udp", "54/udp", "55/udp", "67/udp"}},
		{"T:80,U:53,111", []string{"80/tcp", "53/udp", "111/udp"}},
		{"U:53,111,137,T:21-25,80,139", []string{
			"53/udp", "111/udp", "137/udp",
			"21/tcp", "22/tcp", "23/tcp", "24/tcp", "25/tcp",
			"80/tcp", "139/tcp",
		}},
		// Lowercase prefixes stay on their own segment.
		{"u:53,80", []string{"53/udp", "80/tcp"}},
		{"u:53,u:80", []string{"53/udp", "80/udp"}},
		{"t:80,81", []string{"80/tcp", "81/tcp"}},
		// A lowercase prefix affects only its segment; the carried
		// uppercase protocol resumes after it.
		{"U:53,t:80,111", []string{"53/udp", "80/tcp", "111/udp"}},
		{"U:53,u:80,111", []string{"53/udp", "80/udp", "111/udp"}},
		{"T:80,u:53,81", []string{"80/tcp", "53/udp", "81/tcp"}},
		{"U:53,T:80,u:443,81", []string{"53/udp", "80/tcp", "443/udp", "81/tcp"}},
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

func formatParsedPorts(ports []*port.Port) []string {
	var got []string
	for _, p := range ports {
		proto := "tcp"
		if p.Protocol == protocol.UDP {
			proto = "udp"
		}
		got = append(got, fmt.Sprintf("%d/%s", p.Port, proto))
	}
	return got
}

// -pf and -ep are comma-separated slices, so a list such as U:53,111 arrives
// already split. Carry still has to apply across those slice entries.
func TestParsePortsSliceCarriesNmapProtocolPrefix(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  []string
	}{
		{"split uppercase udp", []string{"U:53", "111"}, []string{"53/udp", "111/udp"}},
		{"joined uppercase udp", []string{"U:53,111"}, []string{"53/udp", "111/udp"}},
		{"split lowercase stays local", []string{"u:53", "80"}, []string{"53/udp", "80/tcp"}},
		{"split mixed resume", []string{"U:53", "t:80", "111"}, []string{"53/udp", "80/tcp", "111/udp"}},
		{"split then tcp qualifier", []string{"U:53", "111", "T:80", "443"}, []string{"53/udp", "111/udp", "80/tcp", "443/tcp"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ports, err := parsePortsSlice(tt.input)
			if err != nil {
				t.Fatalf("parsePortsSlice(%q) returned error: %s", tt.input, err)
			}
			got := formatParsedPorts(ports)
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Fatalf("parsePortsSlice(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParsePortsExcludeAndTopPortsProtocolPrefix(t *testing.T) {
	t.Run("exclude carried udp ports", func(t *testing.T) {
		got, err := ParsePorts(&Options{
			Ports:        "U:53,111,137",
			ExcludePorts: goflags.StringSlice{"U:111,137"},
		})
		if err != nil {
			t.Fatalf("ParsePorts returned error: %s", err)
		}
		want := []string{"53/udp"}
		if fmt.Sprint(formatParsedPorts(got)) != fmt.Sprint(want) {
			t.Fatalf("ParsePorts = %v, want %v", formatParsedPorts(got), want)
		}
	})

	// -ep is parsed on its own, so an unprefixed exclusion is TCP even when
	// -p carried U:. UDP exclusions need their own prefix.
	t.Run("unprefixed exclude does not inherit carried udp from -p", func(t *testing.T) {
		got, err := ParsePorts(&Options{
			Ports:        "U:53,111",
			ExcludePorts: goflags.StringSlice{"111"},
		})
		if err != nil {
			t.Fatalf("ParsePorts returned error: %s", err)
		}
		want := []string{"53/udp", "111/udp"}
		if fmt.Sprint(formatParsedPorts(got)) != fmt.Sprint(want) {
			t.Fatalf("ParsePorts = %v, want %v", formatParsedPorts(got), want)
		}

		got, err = ParsePorts(&Options{
			Ports:        "U:53,111",
			ExcludePorts: goflags.StringSlice{"U:111"},
		})
		if err != nil {
			t.Fatalf("ParsePorts returned error: %s", err)
		}
		want = []string{"53/udp"}
		if fmt.Sprint(formatParsedPorts(got)) != fmt.Sprint(want) {
			t.Fatalf("ParsePorts = %v, want %v", formatParsedPorts(got), want)
		}
	})

	t.Run("exclude lowercase udp does not carry", func(t *testing.T) {
		got, err := ParsePorts(&Options{
			Ports:        "U:53,111",
			ExcludePorts: goflags.StringSlice{"u:53,111"},
		})
		if err != nil {
			t.Fatalf("ParsePorts returned error: %s", err)
		}
		want := []string{"111/udp"}
		if fmt.Sprint(formatParsedPorts(got)) != fmt.Sprint(want) {
			t.Fatalf("ParsePorts = %v, want %v", formatParsedPorts(got), want)
		}
	})

	t.Run("top ports honor carried exclude prefix", func(t *testing.T) {
		got, err := ParsePorts(&Options{
			TopPorts:     "100",
			ExcludePorts: goflags.StringSlice{"T:80,443"},
		})
		if err != nil {
			t.Fatalf("ParsePorts returned error: %s", err)
		}
		for _, p := range got {
			if p.Protocol == protocol.TCP && (p.Port == 80 || p.Port == 443) {
				t.Fatalf("top ports still included excluded %d/tcp", p.Port)
			}
		}
		if len(got) != 98 {
			t.Fatalf("got %d top ports after excluding 80 and 443, want 98", len(got))
		}
	})

	t.Run("ports file carries uppercase prefix", func(t *testing.T) {
		got, err := ParsePorts(&Options{
			PortsFile: goflags.StringSlice{"U:53", "111"},
		})
		if err != nil {
			t.Fatalf("ParsePorts returned error: %s", err)
		}
		want := []string{"53/udp", "111/udp"}
		if fmt.Sprint(formatParsedPorts(got)) != fmt.Sprint(want) {
			t.Fatalf("ParsePorts = %v, want %v", formatParsedPorts(got), want)
		}
	})
}
