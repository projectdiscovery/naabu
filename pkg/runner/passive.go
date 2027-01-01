package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/projectdiscovery/uncover/sources/agent/fofa"
	"github.com/projectdiscovery/uncover/sources/agent/shodan"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

const (
	// passiveSourceInternetDB needs no API key, so it stays the default.
	passiveSourceInternetDB = "shodan-idb"
	// passiveSourceLimit caps the results of one query: keyed sources charge
	// per page, and a single target rarely exposes more services than this.
	passiveSourceLimit = 1000
)

// keyedPassiveSource is a search engine queried once per target CIDR.
type keyedPassiveSource struct {
	agent  sources.Agent
	query  func(cidr string) string
	hasKey func(sources.Keys) bool
	keyEnv string
}

var keyedPassiveSources = map[string]keyedPassiveSource{
	"shodan": {
		agent:  &shodan.Agent{},
		query:  func(cidr string) string { return "net:" + cidr },
		hasKey: func(k sources.Keys) bool { return k.Shodan != "" },
		keyEnv: "SHODAN_API_KEY",
	},
	"fofa": {
		agent:  &fofa.Agent{},
		query:  func(cidr string) string { return fmt.Sprintf("ip=%q", cidr) },
		hasKey: func(k sources.Keys) bool { return k.FofaEmail != "" && k.FofaKey != "" },
		keyEnv: "FOFA_EMAIL and FOFA_KEY",
	},
}

func supportedPassiveSources() []string {
	names := []string{passiveSourceInternetDB}
	for name := range keyedPassiveSources {
		names = append(names, name)
	}
	sort.Strings(names[1:])
	return names
}

func validatePassiveSources(names []string) error {
	for _, name := range names {
		if _, ok := keyedPassiveSources[name]; !ok && name != passiveSourceInternetDB {
			return fmt.Errorf("unsupported passive source %q (supported: %s)", name, strings.Join(supportedPassiveSources(), ", "))
		}
	}
	return nil
}

// usesInternetDB reports whether InternetDB is queried: it is the default
// when no source is named.
func (options *Options) usesInternetDB() bool {
	return len(options.PassiveSources) == 0 || sliceutil.Contains(options.PassiveSources, passiveSourceInternetDB)
}

// passiveService queries the keyed sources through uncover's agents. Only
// these agents are imported, so naabu doesn't pull in every uncover source.
type passiveService struct {
	session *sources.Session
	agents  []sources.Agent
	// secrets are the API keys, removed from errors before they are logged:
	// uncover puts the request URL, which carries the key, in its errors.
	secrets []string
}

// proxyPasswordSecrets collects raw and URL-escaped proxy passwords from both
// the resolved proxy URL and -proxy-auth so error logs never expose them.
func proxyPasswordSecrets(proxyURL, proxyAuth string) []string {
	var out []string
	add := func(pass string) {
		if pass == "" {
			return
		}
		out = append(out, pass, url.QueryEscape(pass), url.PathEscape(pass))
		if enc := strings.TrimPrefix(url.UserPassword("", pass).String(), ":"); enc != "" {
			out = append(out, enc)
		}
	}
	if u, err := url.Parse(proxyURL); err == nil && u.User != nil {
		if pass, ok := u.User.Password(); ok {
			add(pass)
		}
	}
	if _, pass, ok := strings.Cut(proxyAuth, ":"); ok {
		add(pass)
	}
	return out
}

// redact removes all secret occurrences from err in a single pass by merging
// overlapping spans first, so neither inserted "[redacted]" markers nor
// overlapping credentials (e.g. "key=a" and "abcdef...") leave secrets exposed.
func (service *passiveService) redact(err error) string {
	msg := err.Error()
	type span struct{ start, end int }
	var spans []span
	for _, secret := range service.secrets {
		if secret == "" {
			continue
		}
		for offset := 0; offset <= len(msg)-len(secret); {
			idx := strings.Index(msg[offset:], secret)
			if idx < 0 {
				break
			}
			start := offset + idx
			spans = append(spans, span{start: start, end: start + len(secret)})
			offset = start + 1
		}
	}
	if len(spans) == 0 {
		return msg
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	merged := spans[:1]
	for _, s := range spans[1:] {
		last := &merged[len(merged)-1]
		if s.start <= last.end {
			if s.end > last.end {
				last.end = s.end
			}
			continue
		}
		merged = append(merged, s)
	}
	var b strings.Builder
	b.Grow(len(msg))
	pos := 0
	for _, s := range merged {
		b.WriteString(msg[pos:s.start])
		b.WriteString("[redacted]")
		pos = s.end
	}
	b.WriteString(msg[pos:])
	return b.String()
}

// passiveProxyURL turns -proxy and -proxy-auth into the URL the provider
// session expects, like the DNS and service detection clients do.
func passiveProxyURL(options *Options) string {
	proxyURL := options.Proxy
	if proxyURL == "" {
		return ""
	}
	if !strings.Contains(proxyURL, "://") {
		proxyURL = "socks5://" + proxyURL
	}
	if options.ProxyAuth != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			creds := strings.SplitN(options.ProxyAuth, ":", 2)
			if len(creds) == 2 {
				u.User = url.UserPassword(creds[0], creds[1])
				proxyURL = u.String()
			}
		}
	}
	return proxyURL
}

// newPassiveService returns a service for the keyed sources, or nil when only
// InternetDB is used. Keys come from the environment or uncover's provider
// config, as in uncover itself.
func newPassiveService(options *Options) (*passiveService, error) {
	var names []string
	for _, name := range options.PassiveSources {
		if _, ok := keyedPassiveSources[name]; ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	return buildPassiveService(options, names, sources.NewProvider().GetKeys())
}

func buildPassiveService(options *Options, names []string, keys sources.Keys) (*passiveService, error) {
	service := &passiveService{}
	for _, name := range names {
		source := keyedPassiveSources[name]
		if !source.hasKey(keys) {
			return nil, fmt.Errorf("passive source %s needs an API key: set %s or add it to %s", name, source.keyEnv, sources.DefaultProviderConfigLocation)
		}
		service.agents = append(service.agents, source.agent)
	}
	proxyURL := passiveProxyURL(options)
	session, err := sources.NewSession(&keys, options.Retries, 30, 10, names, time.Minute, proxyURL)
	if err != nil {
		return nil, err
	}
	service.session = session
	service.secrets = append(
		[]string{keys.Shodan, keys.FofaKey, url.QueryEscape(keys.Shodan), url.QueryEscape(keys.FofaKey)},
		proxyPasswordSecrets(proxyURL, options.ProxyAuth)...,
	)
	return service, nil
}

// queryPassiveSources adds the ports each keyed source reports for hosts in cidr.
func (r *Runner) queryPassiveSources(ctx context.Context, service *passiveService, cidr string) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		gologger.Warning().Msgf("Couldn't parse %s: %s\n", cidr, err)
		return
	}
	for _, agent := range service.agents {
		results, err := agent.Query(ctx, service.session, &sources.Query{
			Query: keyedPassiveSources[agent.Name()].query(cidr),
			Limit: passiveSourceLimit,
		})
		if err != nil {
			gologger.Warning().Msgf("Couldn't query %s for %s: %s\n", agent.Name(), cidr, service.redact(err))
			continue
		}
		for res := range results {
			if res.Error != nil {
				gologger.Warning().Msgf("Couldn't query %s for %s: %s\n", agent.Name(), cidr, service.redact(res.Error))
				continue
			}
			// Search engines can match on more than the address, so keep only
			// hosts inside the target.
			ip := net.ParseIP(res.IP)
			if ip == nil || res.Port <= 0 || !network.Contains(ip) || r.isExcluded(res.IP) {
				continue
			}
			r.addPassivePortList(ip.String(), []*port.Port{{Port: res.Port, Protocol: resultProtocol(res)}})
		}
	}
}

// resultProtocol returns the transport a result reports: Shodan banners carry
// it as "transport", and also index UDP services.
func resultProtocol(res sources.Result) protocol.Protocol {
	var banner struct {
		Transport string `json:"transport"`
	}
	if json.Unmarshal(res.Raw, &banner) == nil && banner.Transport == "udp" {
		return protocol.UDP
	}
	return protocol.TCP
}

// addPassivePorts records TCP ports a passive source reported for ip.
func (r *Runner) addPassivePorts(ip string, ports []int) {
	var passivePorts []*port.Port
	for _, p := range ports {
		passivePorts = append(passivePorts, &port.Port{Port: p, Protocol: protocol.TCP})
	}
	r.addPassivePortList(ip, passivePorts)
}

// addPassivePortList records ports a passive source reported for ip.
func (r *Runner) addPassivePortList(ip string, passivePorts []*port.Port) {
	filteredPorts, err := excludePorts(r.options, passivePorts)
	if err != nil {
		gologger.Warning().Msgf("Couldn't exclude ports for %s: %s\n", ip, err)
		return
	}
	for _, p := range filteredPorts {
		r.nameResultPorts([]*port.Port{p})
		r.scanner.ScanResults.AddPort(ip, p)
		// ignore OnReceive when verification is enabled
		if r.options.Verify {
			continue
		}
		if r.scanner.OnReceive != nil {
			r.scanner.OnReceive(&result.HostResult{IP: ip, Ports: []*port.Port{p}})
		}
	}
}
