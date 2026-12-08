package runner

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/projectdiscovery/retryabledns"
	iputil "github.com/projectdiscovery/utils/ip"
	osutil "github.com/projectdiscovery/utils/os"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

func (r *Runner) host2ips(target string) (targetIPsV4 []string, targetIPsV6 []string, err error) {
	// If the host is a Domain, then perform resolution and discover all IP
	// addresses for a given host. Else use that host for port scanning
	if !iputil.IsIP(target) {
		var dnsData *retryabledns.DNSData

		for _, order := range r.options.DnsOrder {
			if order == 'l' && r.dnsclient != nil {
				dnsData, err = r.dnsclient.QueryMultiple(target)
				if err == nil && dnsData != nil {
					break
				}
			} else if order == 'p' && r.dnsclientProxy != nil {
				dnsData, err = r.dnsclientProxy.QueryMultiple(target)
				if err == nil && dnsData != nil {
					break
				}
			}
		}

		if dnsData != nil {
			if len(r.options.IPVersion) > 0 {
				if sliceutil.Contains(r.options.IPVersion, scan.IPv4) {
					targetIPsV4 = append(targetIPsV4, dnsData.A...)
				}
				if sliceutil.Contains(r.options.IPVersion, scan.IPv6) {
					targetIPsV6 = append(targetIPsV6, dnsData.AAAA...)
				}
			} else {
				targetIPsV4 = append(targetIPsV4, dnsData.A...)
				targetIPsV6 = append(targetIPsV6, dnsData.AAAA...)
			}
		}

		if len(targetIPsV4) == 0 && len(targetIPsV6) == 0 && r.options.SystemResolver {
			gologger.Debug().Msgf("primary DNS failed for %s, trying system resolver", target)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ipAddrs, sysErr := net.DefaultResolver.LookupIPAddr(ctx, target)
			cancel()
			if sysErr == nil && len(ipAddrs) > 0 {
				for _, ipAddr := range ipAddrs {
					ip := ipAddr.IP
					if ip == nil {
						continue
					}
					if ip.To4() != nil {
						if len(r.options.IPVersion) == 0 || sliceutil.Contains(r.options.IPVersion, scan.IPv4) {
							targetIPsV4 = append(targetIPsV4, ip.String())
						}
					} else if ip.To16() != nil {
						if len(r.options.IPVersion) == 0 || sliceutil.Contains(r.options.IPVersion, scan.IPv6) {
							targetIPsV6 = append(targetIPsV6, ip.String())
						}
					}
				}
			}
		}
		if len(targetIPsV4) == 0 && len(targetIPsV6) == 0 {
			if err != nil {
				gologger.Warning().Msgf("Could not get IP for host: %s\n", target)
				return nil, nil, err
			}
			return targetIPsV4, targetIPsV6, fmt.Errorf("no IP addresses found for host: %s", target)
		}
	} else {
		if iputil.IsIPv4(target) {
			targetIPsV4 = append(targetIPsV4, target)
		} else if iputil.IsIPv6(target) {
			targetIPsV6 = append(targetIPsV6, target)
		}
		gologger.Debug().Msgf("Found %d IPv4 and %d IPv6 addresses for %s\n", len(targetIPsV4), len(targetIPsV6), target)
	}

	return
}

func isOSSupported() bool {
	return osutil.IsLinux() || osutil.IsOSX() || osutil.IsWindows()
}

func getPort(target string) (string, string, bool) {
	host, port, err := net.SplitHostPort(target)
	if err == nil && iputil.IsPort(port) {
		return host, port, true
	}

	return target, "", false
}

// normalizeTarget reduces a URL target such as https://example.com:8443/path
// to host or host:port, the only forms the scanner can resolve. Targets
// without a scheme are returned unchanged. A port is kept only when the URL
// states one, because a scheme alone is not a request to scan its default port.
func normalizeTarget(target string) string {
	if !strings.Contains(target, "://") {
		// "[2001:db8::1]" without a port is a bracketed IPv6 host
		if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
			if ip := net.ParseIP(target[1 : len(target)-1]); ip != nil {
				return ip.String()
			}
		}
		return target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return target
	}
	if port := u.Port(); port != "" {
		return net.JoinHostPort(u.Hostname(), port)
	}
	return u.Hostname()
}
