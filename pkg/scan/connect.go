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
// of sockets or source ports, so the probe never reached the target. Callers
// that report per-host state use it to tell a silent host from one this machine
// could not probe at all.
func IsLocalExhaustion(err error) bool {
	return isLocalExhaustion(err)
}

func (s *Scanner) countLocalFailure(err error) {
	if isLocalExhaustion(err) {
		s.LocalDialFailures.Add(1)
	}
}

func isAddrNotAvailable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || isPlatformAddrNotAvailable(err)
}
