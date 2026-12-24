package runner

import (
	"context"
	"errors"
	"sort"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

type fakePassiveAgent struct {
	name    string
	queries []string
	results []sources.Result
}

func (a *fakePassiveAgent) Name() string { return a.name }

func (a *fakePassiveAgent) Query(_ context.Context, _ *sources.Session, q *sources.Query) (chan sources.Result, error) {
	a.queries = append(a.queries, q.Query)
	ch := make(chan sources.Result, len(a.results))
	for _, res := range a.results {
		ch <- res
	}
	close(ch)
	return ch, nil
}

func TestValidatePassiveSources(t *testing.T) {
	base := Options{Host: []string{"192.168.1.1"}, Rate: 1000, DnsOrder: "l"}

	o := base
	o.PassiveSources = []string{"shodan", "fofa", "shodan-idb"}
	require.NoError(t, o.ValidateOptions())
	require.True(t, o.Passive, "naming a passive source enables -passive")
	require.True(t, o.Stream)

	o = base
	o.PassiveSources = []string{"censys"}
	require.EqualError(t, o.ValidateOptions(), `unsupported passive source "censys" (supported: shodan-idb, fofa, shodan)`)
}

func TestUsesInternetDB(t *testing.T) {
	require.True(t, (&Options{}).usesInternetDB(), "InternetDB is the default")
	require.True(t, (&Options{PassiveSources: []string{"shodan", "shodan-idb"}}).usesInternetDB())
	require.False(t, (&Options{PassiveSources: []string{"shodan"}}).usesInternetDB())
}

func TestPassiveSourceQueries(t *testing.T) {
	require.Equal(t, "net:10.0.0.0/30", keyedPassiveSources["shodan"].query("10.0.0.0/30"))
	require.Equal(t, `ip="10.0.0.0/30"`, keyedPassiveSources["fofa"].query("10.0.0.0/30"))
}

func TestBuildPassiveServiceNeedsKeys(t *testing.T) {
	_, err := buildPassiveService(&Options{}, []string{"shodan"}, sources.Keys{})
	require.ErrorContains(t, err, "passive source shodan needs an API key: set SHODAN_API_KEY")

	_, err = buildPassiveService(&Options{}, []string{"fofa"}, sources.Keys{FofaKey: "k"})
	require.ErrorContains(t, err, "FOFA_EMAIL and FOFA_KEY")

	service, err := buildPassiveService(&Options{}, []string{"shodan", "fofa"}, sources.Keys{Shodan: "k", FofaEmail: "e", FofaKey: "k"})
	require.NoError(t, err)
	require.Len(t, service.agents, 2)
}

func TestQueryPassiveSources(t *testing.T) {
	r, err := NewRunner(&Options{ExcludeIps: "10.0.0.3", ExcludePorts: goflags.StringSlice{"8080"}})
	require.NoError(t, err)

	agent := &fakePassiveAgent{name: "shodan", results: []sources.Result{
		{IP: "10.0.0.1", Port: 22},
		{IP: "10.0.0.1", Port: 443},
		{IP: "10.0.0.2", Port: 80},
		{IP: "10.0.0.2", Port: 8080}, // excluded port
		{IP: "10.0.0.3", Port: 80},   // excluded host
		{IP: "192.0.2.1", Port: 80},  // outside the target
		{IP: "10.0.0.1", Port: 0},    // no port
		{Error: errors.New("quota")}, // reported, then skipped
	}}
	r.queryPassiveSources(context.Background(), &passiveService{agents: []sources.Agent{agent}}, "10.0.0.0/30")

	require.Equal(t, []string{"net:10.0.0.0/30"}, agent.queries)
	got := map[string][]int{}
	for hr := range r.scanner.ScanResults.GetIPsPorts() {
		for _, p := range hr.Ports {
			got[hr.IP] = append(got[hr.IP], p.Port)
		}
		sort.Ints(got[hr.IP])
	}
	require.Equal(t, map[string][]int{"10.0.0.1": {22, 443}, "10.0.0.2": {80}}, got)
}
