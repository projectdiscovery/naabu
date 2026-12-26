package scan

import (
	"errors"
	"net"
	"syscall"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
)

// ConnectVerify is used to verify if ports are accurate using a connect request
func (s *Scanner) ConnectVerify(host string, ports []*port.Port) []*port.Port {
	var verifiedPorts []*port.Port
	for _, p := range ports {
		var (
			conn net.Conn
			err  error
		)
		// dialTarget keeps a UDP probe on its direct socket even when a proxy is
		// configured, so both protocols go through the same dial.
		conn, err = s.dialTarget(host, p, s.timeout, true)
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

func (s *Scanner) countLocalFailure(err error) {
	if isLocalExhaustion(err) {
		s.LocalDialFailures.Add(1)
	}
}

func isAddrNotAvailable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || isPlatformAddrNotAvailable(err)
}
