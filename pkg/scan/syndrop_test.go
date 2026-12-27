//go:build linux || darwin || windows

package scan

import (
	"errors"
	"net"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/routing"
	"github.com/stretchr/testify/require"
)

type noRouteRouter struct{ routing.Router }

func (noRouteRouter) Route(net.IP) (*net.Interface, net.IP, net.IP, error) {
	return nil, nil, nil, errors.New("no route")
}

func (noRouteRouter) RouteWithSrc(net.HardwareAddr, net.IP, net.IP) (*net.Interface, net.IP, net.IP, error) {
	return nil, nil, nil, errors.New("no route")
}

func captureSynDrops(lh *ListenHandler) *[]string {
	var got []string
	lh.OnSynDrop = func(ip string) { got = append(got, ip) }
	return &got
}

// A raw SYN that never leaves this machine must reach the hook, so -port-state
// does not call its host filtered.
func TestSynDroppedBeforeSendIsReported(t *testing.T) {
	orig := PkgRouter
	PkgRouter = noRouteRouter{}
	t.Cleanup(func() { PkgRouter = orig })
	p := &port.Port{Port: 80, Protocol: protocol.TCP}

	t.Run("ipv6 without a socket", func(t *testing.T) {
		lh := &ListenHandler{SourceIP6: net.ParseIP("2001:db8::2")}
		got := captureSynDrops(lh)
		SendAsyncPkg(lh, "2001:db8::1", p, Syn)
		require.Equal(t, []string{"2001:db8::1"}, *got)
	})

	t.Run("ipv4 without a route", func(t *testing.T) {
		lh := &ListenHandler{SourceIp4: net.ParseIP("192.0.2.2")}
		got := captureSynDrops(lh)
		SendAsyncPkg(lh, "192.0.2.1", p, Syn)
		require.Equal(t, []string{"192.0.2.1"}, *got)
	})

	t.Run("ack probes are not reported", func(t *testing.T) {
		lh := &ListenHandler{SourceIP6: net.ParseIP("2001:db8::2")}
		got := captureSynDrops(lh)
		SendAsyncPkg(lh, "2001:db8::1", p, Ack)
		require.Empty(t, *got)
	})

	// Two scans in one process each report only their own dropped probes.
	t.Run("hooks are per handler", func(t *testing.T) {
		a := &ListenHandler{SourceIP6: net.ParseIP("2001:db8::2")}
		b := &ListenHandler{SourceIP6: net.ParseIP("2001:db8::3")}
		gotA := captureSynDrops(a)
		gotB := captureSynDrops(b)
		SendAsyncPkg(a, "2001:db8::1", p, Syn)
		require.Equal(t, []string{"2001:db8::1"}, *gotA)
		require.Empty(t, *gotB)
	})
}
