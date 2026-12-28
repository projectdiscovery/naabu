package runner

import (
	"net"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/stretchr/testify/require"
)

// The send phase sizes a target by its address count in a signed 64-bit
// integer, so an IPv6 /64 counts as zero and a /65 or wider overflows to a
// negative number. Nothing is probed for either, and replaying such a target
// reported every address in it as filtered, one map entry at a time.
func TestCanReplayTargetMatchesTheSendPhaseArithmetic(t *testing.T) {
	tests := []struct {
		name   string
		target *net.IPNet
		replay bool
		why    string
	}{
		{"ipv4 /24", &net.IPNet{IP: net.ParseIP("192.0.2.0"), Mask: net.CIDRMask(24, 32)}, true, "256 addresses were probed"},
		{"ipv4 /8", &net.IPNet{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(8, 32)}, true, "16.8M addresses fit the send loop"},
		{"ipv6 /120", &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(120, 128)}, true, "256 addresses were probed"},
		{"ipv6 /64", &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(64, 128)}, false, "2^64 overflows the send loop's count to zero"},
		{"ipv6 /65", &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(65, 128)}, false, "2^63 overflows the send loop's count to negative"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.replay, canReplayTarget(test.target), test.why)
		})
	}
}

// The send loop sizes each port tier as the summed address count of every
// target times the tier's port count, in a signed 64-bit integer. When that
// product overflows nothing is sent, even for a target whose own count fits,
// so no target of that scan may be replayed as silent.
func TestReplaySkipsAScanTheSendPhaseCouldNotSize(t *testing.T) {
	tests := []struct {
		name    string
		targets []string
		ports   []int
		replay  bool
	}{
		{"ipv6 /66 on two ports", []string{"2001:db8::/66"}, []int{80, 443}, false},
		{"ipv6 /66 on one port", []string{"2001:db8::/66"}, []int{80}, true},
		{"ipv6 /65 next to an ipv4 /24", []string{"2001:db8::/65", "192.0.2.0/24"}, []int{80}, false},
		{"ipv4 /24 alone", []string{"192.0.2.0/24"}, []int{80, 443}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := newConnectRunner(t)
			r.options.PortState = true
			r.options.NoPortPriority = true
			r.countFiltered.Store(true)
			r.scanFinished.Store(true)
			r.scanner.Ports = nil
			for _, p := range test.ports {
				r.scanner.Ports = append(r.scanner.Ports, &port.Port{Port: p, Protocol: protocol.TCP})
			}
			for _, cidr := range test.targets {
				_, network, err := net.ParseCIDR(cidr)
				require.NoError(t, err)
				if network.IP.To4() != nil {
					r.scanTargets4 = append(r.scanTargets4, network)
				} else {
					r.scanTargets6 = append(r.scanTargets6, network)
				}
			}

			states := r.computePortStates(result.NewResult())

			if test.replay {
				require.NotEmpty(t, states.silent)
			} else {
				require.Empty(t, states.silent, "nothing was sent, so nothing is silent")
				require.Empty(t, states.overrides)
			}
		})
	}
}
