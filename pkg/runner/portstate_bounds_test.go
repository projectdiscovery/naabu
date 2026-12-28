package runner

import (
	"net"
	"testing"

	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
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
// target times the tier's port count, in a signed 64-bit integer. An overflow
// there used to mean a scan that probed part of its space and then reported the
// rest as silent; the scan is refused before the first probe instead.
func TestScanIndexRefusesAScanThatCannotBeSized(t *testing.T) {
	tests := []struct {
		name    string
		targets []string
		ports   []int
		refused bool
	}{
		{"ipv6 /66 on two ports", []string{"2001:db8::/66"}, []int{80, 443}, true},
		{"ipv6 /66 on one port", []string{"2001:db8::/66"}, []int{80}, false},
		{"ipv6 /65 next to an ipv4 /24", []string{"2001:db8::/65", "192.0.2.0/24"}, []int{80, 443}, true},
		{"ipv4 /24 alone", []string{"192.0.2.0/24"}, []int{80, 443}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var targetsCount uint64
			for _, cidr := range test.targets {
				_, network, err := net.ParseCIDR(cidr)
				require.NoError(t, err)
				targetsCount += mapcidr.AddressCountIpnet(network)
			}
			ports := make([]*port.Port, 0, len(test.ports))
			for _, p := range test.ports {
				ports = append(ports, &port.Port{Port: p, Protocol: protocol.TCP})
			}

			err := scanIndexFits(targetsCount, buildPortTiers(ports, false))
			if test.refused {
				require.Error(t, err, "a scan whose index does not fit is refused before it sends")
				require.Contains(t, err.Error(), "scan too large")
				return
			}
			require.NoError(t, err)
		})
	}
}
