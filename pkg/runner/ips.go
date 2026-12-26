package runner

import (
	"net"
	"strings"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/mapcidr/asn"
	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
)

// nonUnicastRanges can never be a scan target, so they are always excluded.
// Dialing 0.0.0.0/8 or :: reaches the scanning host itself and reports its own
// services as the target's, and multicast/reserved space only wastes probes
// (1/8 of IPv4, so a 0.0.0.0/0 scan spent 12.5% of its packets on it).
// Private, loopback and link-local ranges stay scannable on purpose.
var nonUnicastRanges = []string{
	"0.0.0.0/8",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"ff00::/8",
}

func (r *Runner) parseExcludedIps(options *Options) ([]string, error) {
	var excludedIps []string
	if options.ExcludeIps != "" {
		for _, host := range strings.Split(options.ExcludeIps, ",") {
			ips, err := r.getExcludeItems(host)
			if err != nil {
				return nil, err
			}
			excludedIps = append(excludedIps, ips...)
		}
	}

	if options.ExcludeIpsFile != "" {
		for host, err := range fileutil.Lines(options.ExcludeIpsFile) {
			if err != nil {
				return excludedIps, err
			}
			ips, err := r.getExcludeItems(host)
			if err != nil {
				return nil, err
			}
			excludedIps = append(excludedIps, ips...)
		}
	}

	return excludedIps, nil
}

// isExcluded reports whether ip matches the user supplied exclude list
// (-exclude-hosts / -exclude-file), the deny list of a library caller's
// NetworkPolicyOptions, or nonUnicastRanges.
func (r *Runner) isExcluded(ip string) bool {
	return r.excludedIpsNP != nil && !r.excludedIpsNP.ValidateAddress(ip)
}

// cidrsForASN is a variable so tests can avoid the asnmap API.
var cidrsForASN = asn.GetCIDRsForASNNum

// asnData is a variable so tests can avoid the asnmap API.
var asnData = func(value string) ([]*asnmap.Response, error) {
	return asn.DefaultClient.GetData(value[2:])
}

// excludeCIDRsForASN returns every range of an ASN, IPv6 included:
// asn.GetCIDRsForASNNum keeps only IPv4, which would let the IPv6 hosts of an
// excluded network through.
func excludeCIDRsForASN(value string) ([]*net.IPNet, error) {
	data, err := asnData(value)
	if err != nil {
		return nil, err
	}
	return asnmap.GetCIDR(data)
}

// getExcludeItems accepts every form -host does (URL, host:port, bracketed
// IPv6, ASN). The port is dropped: exclusions apply to the whole host. Blank
// entries (an empty line in -ef, a trailing comma in -eh) are skipped.
func (r *Runner) getExcludeItems(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	isURL := strings.Contains(s, "://")
	s = normalizeTarget(s)
	if !isURL && asn.IsASN(s) {
		cidrs, err := excludeCIDRsForASN(s)
		if err != nil {
			return nil, err
		}
		items := make([]string, 0, len(cidrs))
		for _, cidr := range cidrs {
			items = append(items, cidr.String())
		}
		return items, nil
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if isIpOrCidr(s) {
		return []string{s}, nil
	}

	ips4, ips6, err := r.host2ips(s)
	if err != nil {
		return nil, err
	}
	return append(ips4, ips6...), nil
}

func isIpOrCidr(s string) bool {
	return iputil.IsIP(s) || iputil.IsCIDR(s)
}
