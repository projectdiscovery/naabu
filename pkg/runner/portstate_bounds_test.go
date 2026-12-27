package runner

import (
	"net"
	"testing"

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
