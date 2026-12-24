package runner

import (
	"context"
	"fmt"
	"net"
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
	session, err := sources.NewSession(&keys, options.Retries, 30, 10, names, time.Minute, options.Proxy)
	if err != nil {
		return nil, err
	}
	service.session = session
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
			gologger.Warning().Msgf("Couldn't query %s for %s: %s\n", agent.Name(), cidr, err)
			continue
		}
		for res := range results {
			if res.Error != nil {
				gologger.Warning().Msgf("Couldn't query %s for %s: %s\n", agent.Name(), cidr, res.Error)
				continue
			}
			// Search engines can match on more than the address, so keep only
			// hosts inside the target.
			ip := net.ParseIP(res.IP)
			if ip == nil || res.Port <= 0 || !network.Contains(ip) || r.isExcluded(res.IP) {
				continue
			}
			r.addPassivePorts(ip.String(), []int{res.Port})
		}
	}
}

// addPassivePorts records ports a passive source reported for ip.
func (r *Runner) addPassivePorts(ip string, ports []int) {
	var passivePorts []*port.Port
	for _, p := range ports {
		passivePorts = append(passivePorts, &port.Port{Port: p, Protocol: protocol.TCP})
	}

	filteredPorts, err := excludePorts(r.options, passivePorts)
	if err != nil {
		gologger.Warning().Msgf("Couldn't exclude ports for %s: %s\n", ip, err)
		return
	}
	for _, p := range filteredPorts {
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
