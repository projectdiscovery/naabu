package scan

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
)

// ConnectVerify is used to verify if ports are accurate using a connect request
func (s *Scanner) ConnectVerify(host string, ports []*port.Port) []*port.Port {
	var verifiedPorts []*port.Port
	for _, p := range ports {
		var (
			conn net.Conn
			err  error
		)
		if p.Protocol == protocol.UDP && s.proxyDialer != nil {
			// The socks5 dialer accepts only the tcp networks, so keep the
			// direct UDP probe the verification always used.
			target := net.JoinHostPort(host, fmt.Sprint(p.Port))
			conn, err = net.DialTimeout(p.Protocol.String(), target, s.timeout)
		} else {
			conn, err = s.dialTarget(host, p, s.timeout, true)
		}
		if err != nil {
			s.countLocalFailure(err)
			continue
		}
		gologger.Debug().Msgf("Validated active port %d on %s\n", p.Port, host)
		_ = conn.Close()
		verifiedPorts = append(verifiedPorts, p)
	}
	return verifiedPorts
}

// isLocalExhaustion reports whether a dial failed because this machine ran
// out of sockets or source ports, not because the target port is closed.
func isLocalExhaustion(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) || isPlatformExhaustion(err)
}

// IsRefused reports whether a dial failed because the target answered with a
// reset, which makes the port closed rather than filtered.
func IsRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || isPlatformRefused(err)
}

// IsLocalExhaustion reports whether a dial failed because this machine ran out
// of sockets or source ports. It is narrower than IsLocalDialFailure: the
// exhaustion counter and its warning use this one, because a permission failure
// is a different problem.
func IsLocalExhaustion(err error) bool {
	return isLocalExhaustion(err)
}

// IsLocalDialFailure reports whether a dial failed on this machine rather than
// at the target: no sockets or source ports left, no permission to open one, or
// no route to the address family at all. Either way no probe reached the target,
// so a host that saw only these has an unknown port state rather than a
// filtered one. A machine without an IPv6 route answers every IPv6 connect with
// ENETUNREACH before a packet leaves, and counting those as filtered reported a
// host as silent when it was never asked.
func IsLocalDialFailure(err error) bool {
	return isLocalExhaustion(err) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.ENETUNREACH) || isPlatformPermissionDenied(err) || isPlatformUnreachable(err)
}

func (s *Scanner) countLocalFailure(err error) {
	if isLocalExhaustion(err) {
		s.LocalDialFailures.Add(1)
	}
}

func isAddrNotAvailable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || isPlatformAddrNotAvailable(err)
}
