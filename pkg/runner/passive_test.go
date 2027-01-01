package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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

func TestPassiveServiceProxy(t *testing.T) {
	keys := sources.Keys{Shodan: "k"}
	for _, tc := range []struct{ proxy, auth, want string }{
		{"127.0.0.1:1080", "", "socks5://127.0.0.1:1080"},
		{"proxy.local:1080", "user:pass", "socks5://user:pass@proxy.local:1080"},
		{"socks5://127.0.0.1:1080", "", "socks5://127.0.0.1:1080"},
	} {
		service, err := buildPassiveService(&Options{Proxy: tc.proxy, ProxyAuth: tc.auth}, []string{"shodan"}, keys)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodGet, "https://api.shodan.io/", nil)
		require.NoError(t, err)
		got, err := service.session.Client.HTTPClient.Transport.(*http.Transport).Proxy(req)
		require.NoError(t, err)
		require.NotNil(t, got, "keyed queries must go through -proxy %s", tc.proxy)
		require.Equal(t, tc.want, got.String())
	}
}

func TestPassiveServiceRedactsKeys(t *testing.T) {
	service, err := buildPassiveService(&Options{}, []string{"shodan", "fofa"}, sources.Keys{Shodan: "shodansecret", FofaEmail: "e", FofaKey: "fofasecret"})
	require.NoError(t, err)
	// the error uncover's Session.Do returns on a non-200 reply
	msg := service.redact(errors.New("unexpected status code 401 received from https://api.shodan.io/shodan/host/search?key=shodansecret&query=net:10.0.0.1/32&page=1 and https://fofa.info/api/v1/search/all?key=fofasecret"))
	require.NotContains(t, msg, "shodansecret")
	require.NotContains(t, msg, "fofasecret")
	require.Contains(t, msg, "key=[redacted]")
}

func TestQueryPassiveSourcesTransport(t *testing.T) {
	r, err := NewRunner(&Options{ExcludePorts: goflags.StringSlice{"u:161"}})
	require.NoError(t, err)

	agent := &fakePassiveAgent{name: "shodan", results: []sources.Result{
		{IP: "10.0.0.1", Port: 53, Raw: []byte(`{"transport":"udp","port":53}`)},
		{IP: "10.0.0.1", Port: 161, Raw: []byte(`{"transport":"udp","port":161}`)}, // excluded udp port
		{IP: "10.0.0.1", Port: 22, Raw: []byte(`{"transport":"tcp","port":22}`)},
		{IP: "10.0.0.1", Port: 80, Raw: []byte(`["10.0.0.1","80",""]`)}, // fofa row
	}}
	r.queryPassiveSources(context.Background(), &passiveService{agents: []sources.Agent{agent}}, "10.0.0.1/32")

	got := map[string]bool{}
	for hr := range r.scanner.ScanResults.GetIPsPorts() {
		for _, p := range hr.Ports {
			got[fmt.Sprintf("%d/%s", p.Port, p.Protocol)] = true
		}
	}
	require.Equal(t, map[string]bool{"53/udp": true, "22/tcp": true, "80/tcp": true}, got)
}

func TestPassiveServiceRedactsProxyCredentials(t *testing.T) {
	service, err := buildPassiveService(
		&Options{Proxy: "127.0.0.1:1080", ProxyAuth: "alice:p@ss word!"},
		[]string{"shodan"},
		sources.Keys{Shodan: "shodankey"},
	)
	require.NoError(t, err)
	msg := service.redact(errors.New(`Get "https://api.shodan.io/shodan/host/search?key=shodankey": proxyconnect tcp: socks5://alice:p%40ss%20word%21@127.0.0.1:1080: connection refused`))
	require.NotContains(t, msg, "shodankey")
	require.NotContains(t, msg, "p%40ss%20word%21")
	require.NotContains(t, msg, "p@ss word!")
	require.Contains(t, msg, "alice:[redacted]@127.0.0.1:1080")

	embedded, err := buildPassiveService(
		&Options{Proxy: "socks5://bob:s3cr3t%2Fpass@127.0.0.1:1080"},
		[]string{"shodan"},
		sources.Keys{Shodan: "shodankey"},
	)
	require.NoError(t, err)
	emsg := embedded.redact(errors.New(`proxyconnect tcp: socks5://bob:s3cr3t%2Fpass@127.0.0.1:1080: connection refused`))
	require.NotContains(t, emsg, "s3cr3t%2Fpass")
	require.NotContains(t, emsg, "s3cr3t/pass")
	require.Contains(t, emsg, "bob:[redacted]@127.0.0.1:1080")

	shortPass, err := buildPassiveService(
		&Options{Proxy: "127.0.0.1:1080", ProxyAuth: "alice:e"},
		[]string{"shodan"},
		sources.Keys{Shodan: "shodankey"},
	)
	require.NoError(t, err)
	smsg := shortPass.redact(errors.New(`proxyconnect tcp: socks5://alice:e@127.0.0.1:1080: dial tcp 127.0.0.1:1080: connection refused`))
	require.NotContains(t, smsg, "alice:e@")
	require.NotContains(t, smsg, "[r[")
	require.Contains(t, smsg, ":[redacted]@127.0.0.1:1080")
	require.Less(t, len(smsg), 256)

	overlap, err := buildPassiveService(
		&Options{Proxy: "127.0.0.1:1080", ProxyAuth: "alice:key=a"},
		[]string{"shodan"},
		sources.Keys{Shodan: "abcdef0123456789abcdef0123456789"},
	)
	require.NoError(t, err)
	omsg := overlap.redact(errors.New("https://api.shodan.io/shodan/host/search?key=abcdef0123456789abcdef0123456789"))
	require.NotContains(t, omsg, "abcdef0123456789abcdef0123456789")
	require.NotContains(t, omsg, "bcdef0123456789")
	require.Contains(t, omsg, "?[redacted]")
}
