package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOptions(t *testing.T) {
	options := Options{}
	assert.ErrorIs(t, errNoInputList, options.ValidateOptions())

	options.Host = []string{"target1", "target2"}
	options.Timeout = 2
	assert.EqualError(t, options.ValidateOptions(), errkit.Wrap(errZeroValue, "rate").Error())

	options.Resolvers = "aaabbbccc"
	assert.NotNil(t, options.ValidateOptions())

	options.Rate = 2
	options.ConnectPayload = "aabbcc"
	options.ScanType = SynScan
	assert.EqualError(t, options.ValidateOptions(), "connect payload can only be used with connect scan")
}

func TestValidateDashboardUploadWithoutInput(t *testing.T) {
	// -dashboard-upload uploads a results file and scans nothing
	options := Options{AssetFileUpload: "results.jsonl", Rate: 1000, DnsOrder: "l", ScanType: ConnectScan}
	assert.Nil(t, options.ValidateOptions())
}

func TestValidateTimingShardTxRanges(t *testing.T) {
	base := Options{
		Host:     []string{"example.com"},
		Rate:     1000,
		DnsOrder: "l",
		ScanType: ConnectScan,
	}

	t.Run("valid defaults", func(t *testing.T) {
		o := base
		assert.Nil(t, o.ValidateOptions())
	})
	t.Run("timing too high", func(t *testing.T) {
		o := base
		o.TimingTemplate = 6
		assert.ErrorContains(t, o.ValidateOptions(), "timing template")
	})
	t.Run("timing negative", func(t *testing.T) {
		o := base
		o.TimingTemplate = -1
		assert.ErrorContains(t, o.ValidateOptions(), "timing template")
	})
	t.Run("shard index out of range", func(t *testing.T) {
		o := base
		o.Shard, o.ShardTotal = 5, 4
		assert.ErrorContains(t, o.ValidateOptions(), "invalid shard")
	})
	t.Run("shard index zero", func(t *testing.T) {
		o := base
		o.Shard, o.ShardTotal = 0, 4
		assert.ErrorContains(t, o.ValidateOptions(), "invalid shard")
	})
	t.Run("valid shard", func(t *testing.T) {
		o := base
		o.Shard, o.ShardTotal = 2, 4
		assert.Nil(t, o.ValidateOptions())
	})
	t.Run("tx workers too high", func(t *testing.T) {
		o := base
		o.TxWorkers = 300
		assert.ErrorContains(t, o.ValidateOptions(), "tx-workers")
	})
	t.Run("tx workers negative", func(t *testing.T) {
		o := base
		o.TxWorkers = -1
		assert.ErrorContains(t, o.ValidateOptions(), "tx-workers")
	})
}

// TestConnectScanRateDoesNotClobberExplicitRate guards the unprivileged
// connect-scan fallback: it must only replace a rate the user left alone, not
// an explicit -rate that happens to equal the SYN default.
func TestConnectScanRateDoesNotClobberExplicitRate(t *testing.T) {
	origPriv := privileges.IsPrivileged
	defer func() { privileges.IsPrivileged = origPriv }()
	privileges.IsPrivileged = false

	base := Options{
		Host:     []string{"example.com"},
		DnsOrder: "l",
		ScanType: ConnectScan,
	}

	t.Run("unset rate gets the connect scan default", func(t *testing.T) {
		o := base
		o.Rate = DefaultRateSynScan
		assert.Nil(t, o.ValidateOptions())
		assert.Equal(t, DefaultRateConnectScan, o.Rate)
	})

	t.Run("explicit rate equal to the syn default is honored", func(t *testing.T) {
		o := base
		o.Rate = DefaultRateSynScan
		o.RateSet = true
		assert.Nil(t, o.ValidateOptions())
		assert.Equal(t, DefaultRateSynScan, o.Rate)
	})

	t.Run("explicit non default rate is honored", func(t *testing.T) {
		o := base
		o.Rate = 2000
		o.RateSet = true
		assert.Nil(t, o.ValidateOptions())
		assert.Equal(t, 2000, o.Rate)
	})

	// The cases above set RateSet directly; this one goes through the parser so
	// that ParseOptions is what has to notice the explicit flag.
	t.Run("parser marks an explicit rate", func(t *testing.T) {
		origArgs := os.Args
		defer func() { os.Args = origArgs }()

		tests := []struct {
			name string
			args []string
			want int
		}{
			{"explicit -rate equal to the syn default", []string{"naabu", "-host", "127.0.0.1", "-p", "80", "-rate", "1000", "-silent"}, DefaultRateSynScan},
			{"unset -rate", []string{"naabu", "-host", "127.0.0.1", "-p", "80", "-silent"}, DefaultRateConnectScan},
		}
		for _, tt := range tests {
			os.Args = tt.args
			o := ParseOptions()
			assert.Equal(t, tt.want, o.Rate, tt.name)
		}
	})
}

func TestDnsOrderValidation(t *testing.T) {
	base := Options{
		Host:     []string{"example.com"},
		Rate:     1000,
		DnsOrder: "l",
		ScanType: ConnectScan,
	}

	t.Run("valid local only", func(t *testing.T) {
		o := base
		o.DnsOrder = "l"
		assert.Nil(t, o.ValidateOptions())
	})

	t.Run("valid proxy only with proxy set", func(t *testing.T) {
		o := base
		o.DnsOrder = "p"
		o.Proxy = "127.0.0.1:1080"
		assert.Nil(t, o.ValidateOptions())
	})

	t.Run("valid local then proxy with proxy set", func(t *testing.T) {
		o := base
		o.DnsOrder = "lp"
		o.Proxy = "127.0.0.1:1080"
		assert.Nil(t, o.ValidateOptions())
	})

	t.Run("valid proxy then local with proxy set", func(t *testing.T) {
		o := base
		o.DnsOrder = "pl"
		o.Proxy = "127.0.0.1:1080"
		assert.Nil(t, o.ValidateOptions())
	})

	t.Run("invalid dns-order value", func(t *testing.T) {
		o := base
		o.DnsOrder = "x"
		assert.EqualError(t, o.ValidateOptions(), "dns-order must be one of p, l, lp, pl")
	})

	t.Run("proxy-only dns-order without proxy flag", func(t *testing.T) {
		o := base
		o.DnsOrder = "p"
		o.Proxy = ""
		assert.EqualError(t, o.ValidateOptions(), "dns-order 'p' (proxy-only) requires --proxy to be set")
	})

	t.Run("lp dns-order without proxy flag is valid", func(t *testing.T) {
		o := base
		o.DnsOrder = "lp"
		o.Proxy = ""
		assert.Nil(t, o.ValidateOptions())
	})

	t.Run("pl dns-order without proxy flag is valid", func(t *testing.T) {
		o := base
		o.DnsOrder = "pl"
		o.Proxy = ""
		assert.Nil(t, o.ValidateOptions())
	})
}

func TestServiceVersionValidation(t *testing.T) {
	base := Options{
		Host:     []string{"example.com"},
		Rate:     1000,
		DnsOrder: "l",
		ScanType: ConnectScan,
	}

	t.Run("service version enabled with defaults", func(t *testing.T) {
		o := base
		o.ServiceVersion = true
		err := o.ValidateOptions()
		assert.Nil(t, err)
		assert.Equal(t, 25, o.ServiceVersionWorkers)
		assert.Equal(t, 5*time.Second, o.ServiceVersionTimeout)
	})

	t.Run("service version with custom workers", func(t *testing.T) {
		o := base
		o.ServiceVersion = true
		o.ServiceVersionWorkers = 50
		o.ServiceVersionTimeout = 10 * time.Second
		err := o.ValidateOptions()
		assert.Nil(t, err)
		assert.Equal(t, 50, o.ServiceVersionWorkers)
		assert.Equal(t, 10*time.Second, o.ServiceVersionTimeout)
	})

	t.Run("service version with zero workers gets default", func(t *testing.T) {
		o := base
		o.ServiceVersion = true
		o.ServiceVersionWorkers = 0
		err := o.ValidateOptions()
		assert.Nil(t, err)
		assert.Equal(t, 25, o.ServiceVersionWorkers)
	})

	t.Run("service version with zero timeout gets default", func(t *testing.T) {
		o := base
		o.ServiceVersion = true
		o.ServiceVersionTimeout = 0
		err := o.ValidateOptions()
		assert.Nil(t, err)
		assert.Equal(t, 5*time.Second, o.ServiceVersionTimeout)
	})

	t.Run("service discovery without service version is valid", func(t *testing.T) {
		o := base
		o.ServiceDiscovery = true
		err := o.ValidateOptions()
		assert.Nil(t, err)
	})

	t.Run("service version not enabled does not set defaults", func(t *testing.T) {
		o := base
		err := o.ValidateOptions()
		assert.Nil(t, err)
		assert.Equal(t, 0, o.ServiceVersionWorkers)
	})
}

func TestNmapOutputToStdoutDisablesResultLines(t *testing.T) {
	tests := []struct {
		xml, grep string
		want      bool
	}{
		{xml: "-", want: true},
		{grep: "-", want: true},
		{xml: "scan.xml", grep: "scan.gnmap", want: false},
		{want: false},
	}
	for _, tc := range tests {
		o := Options{Host: []string{"192.168.1.1"}, Rate: 1000, DnsOrder: "l", XMLOutput: tc.xml, GrepOutput: tc.grep}
		require.NoError(t, o.ValidateOptions())
		assert.Equal(t, tc.want, o.DisableStdout, "-oX %q -oG %q", tc.xml, tc.grep)
	}
}

func TestDiscoveryProbesEnableHostDiscovery(t *testing.T) {
	origPriv := privileges.IsPrivileged
	t.Cleanup(func() { privileges.IsPrivileged = origPriv })
	privileges.IsPrivileged = true

	probes := []Options{
		{IcmpEchoRequestProbe: true},
		{IcmpTimestampRequestProbe: true},
		{IcmpAddressMaskRequestProbe: true},
		{ArpPing: true},
		{IPv6NeighborDiscoveryPing: true},
		{TcpSynPingProbes: []string{"80"}},
		{TcpAckPingProbes: []string{"443"}},
	}
	for _, o := range probes {
		o.Host, o.Rate, o.DnsOrder = []string{"192.168.1.1"}, 1000, "l"
		require.NoError(t, o.ValidateOptions())
		assert.True(t, o.WithHostDiscovery, "a probe flag must turn on host discovery")
	}

	only := Options{Host: []string{"192.168.1.1"}, Rate: 1000, DnsOrder: "l", IcmpEchoRequestProbe: true, OnlyHostDiscovery: true}
	require.NoError(t, only.ValidateOptions(), "-sn -pe must pass")

	none := Options{Host: []string{"192.168.1.1"}, Rate: 1000, DnsOrder: "l"}
	require.NoError(t, none.ValidateOptions())
	assert.False(t, none.WithHostDiscovery, "host discovery stays off without probes")
}

func TestDiscoveryOnlyRejectsProxy(t *testing.T) {
	origPriv := privileges.IsPrivileged
	t.Cleanup(func() { privileges.IsPrivileged = origPriv })
	privileges.IsPrivileged = true

	// Without the guard this would fall through to a port scan.
	for _, opts := range []Options{
		{Host: []string{"192.168.1.1"}, Rate: 1000, DnsOrder: "l", OnlyHostDiscovery: true, Proxy: "socks5://127.0.0.1:1080"},
		{Host: []string{"192.168.1.1"}, Rate: 1000, DnsOrder: "l", OnlyHostDiscovery: true, IcmpEchoRequestProbe: true, Proxy: "socks5://127.0.0.1:1080"},
	} {
		err := opts.ValidateOptions()
		require.Error(t, err)
		require.Contains(t, err.Error(), "host discovery (-sn) can't be used with a proxy")
	}
}

func TestValidateProxyOption(t *testing.T) {
	valid := []string{
		"127.0.0.1:1080",
		"[::1]:1080",
		"proxy.example.com:1080",
		"tor_proxy:9050",
		"socks5://tor_proxy:9050",
		"socks5://127.0.0.1:1080",
		"socks5h://127.0.0.1:1080",
		"socks5://user:pass@127.0.0.1:1080",
	}
	for _, p := range valid {
		t.Run("valid/"+p, func(t *testing.T) {
			opts := Options{Host: []string{"127.0.0.1"}, Rate: 1000, DnsOrder: "l", ScanType: ConnectScan, Proxy: p}
			require.NoError(t, opts.ValidateOptions())
		})
	}

	invalid := []string{
		"http://127.0.0.1:1080",
		"https://127.0.0.1:1080",
		"socks5://127.0.0.1:abc",
		"socks5://127.0.0.1:0",
		"socks5://127.0.0.1:99999",
		"socks5://127.0.0.1",
		"socks5://",
		"127.0.0.1",
		"127.0.0.1:notaportname",
		"127.0.0.1/path:1080",
		":1080",
	}
	for _, p := range invalid {
		t.Run("invalid/"+p, func(t *testing.T) {
			opts := Options{Host: []string{"127.0.0.1"}, Rate: 1000, DnsOrder: "l", ScanType: ConnectScan, Proxy: p}
			require.Error(t, opts.ValidateOptions(), "expected -proxy %q to be rejected", p)
		})
	}

	t.Run("does not leak credentials in error messages", func(t *testing.T) {
		const secret = "s3cr3tProxyPass"
		for _, p := range []string{
			"socks5://alice:" + secret + "@127.0.0.1:0",
			"socks5://alice:" + secret + "@127.0.0.1",
			"alice:" + secret + "@127.0.0.1",
			"socks5://alice:" + secret + "@127.0.0.1:1080\n",
		} {
			opts := Options{Host: []string{"127.0.0.1"}, Rate: 1000, DnsOrder: "l", ScanType: ConnectScan, Proxy: p}
			err := opts.ValidateOptions()
			require.Error(t, err)
			require.NotContains(t, err.Error(), secret)
		}
	})
}

func TestNmapCLIRejectsProxy(t *testing.T) {
	opts := Options{
		Host:     []string{"192.168.1.1"},
		Rate:     1000,
		DnsOrder: "l",
		ScanType: ConnectScan,
		NmapCLI:  "nmap -sT -Pn -n",
		Proxy:    "127.0.0.1:1080",
	}
	err := opts.ValidateOptions()
	require.Error(t, err)
	require.Contains(t, err.Error(), "-nmap-cli can't be used with a proxy")
}

func TestResolversSkipEmptyItems(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolvers.txt")
	require.NoError(t, os.WriteFile(file, []byte("\n 1.1.1.1 \n\n8.8.8.8:53\n  \n"), 0o600))

	for _, resolvers := range []string{file, ",1.1.1.1, ,8.8.8.8:53,"} {
		o := Options{Host: []string{"192.168.1.1"}, Rate: 1000, DnsOrder: "l", Resolvers: resolvers}
		require.NoError(t, o.ValidateOptions())
		assert.Equal(t, []string{"1.1.1.1", "8.8.8.8:53"}, o.baseResolvers, resolvers)
	}
}

// validNumericOptions is the smallest Options that passes validation, so each
// case below changes exactly one numeric option.
func validNumericOptions() *Options {
	return &Options{
		Host:                  []string{"example.com"},
		Rate:                  1000,
		DnsOrder:              "l",
		ScanType:              ConnectScan,
		Threads:               1,
		Retries:               1,
		WarmUpTime:            2,
		ServiceVersionWorkers: 25,
		ServiceVersionTimeout: 5 * time.Second,
	}
}

// Every numeric option refuses a value that cannot mean what the user asked,
// instead of being quietly reinterpreted somewhere down the scan.
func TestValidateRefusesImpossibleNumericOptions(t *testing.T) {
	cases := map[string]struct {
		apply func(*Options)
		want  string
	}{
		"negative retries":       {func(o *Options) { o.Retries = -2 }, "invalid -retries -2 (must not be negative; 0 uses the default)"},
		"negative warm-up":       {func(o *Options) { o.WarmUpTime = -1 }, "invalid -warm-up-time -1 (must not be negative; 0 uses the default)"},
		"negative max-runtime":   {func(o *Options) { o.MaxRuntime = -time.Second }, "invalid -max-runtime -1s (must not be negative; 0 means no limit)"},
		"negative timeout":       {func(o *Options) { o.Timeout = -time.Second }, "invalid -timeout -1s (must not be negative; 0 uses the scan type default)"},
		"negative read timeout":  {func(o *Options) { o.InputReadTimeout = -time.Second }, "invalid -input-read-timeout -1s (must not be negative)"},
		"negative stats":         {func(o *Options) { o.StatsInterval = -1 }, "invalid -stats-interval -1 (must not be negative)"},
		"metrics port too large": {func(o *Options) { o.MetricsPort = 70000 }, "invalid -metrics-port 70000 (valid range 0-65535, 0 disables the endpoint)"},
		"metrics port negative":  {func(o *Options) { o.MetricsPort = -1 }, "invalid -metrics-port -1 (valid range 0-65535, 0 disables the endpoint)"},
		"sV workers negative":    {func(o *Options) { o.ServiceVersionWorkers = -1 }, "invalid -sV-workers -1 (must not be negative; 0 uses the default)"},
		"sV timeout negative":    {func(o *Options) { o.ServiceVersionTimeout = -time.Second }, "invalid -sV-timeout -1s (must not be negative; 0 uses the default)"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			options := validNumericOptions()
			c.apply(options)
			require.EqualError(t, options.ValidateOptions(), c.want)
		})
	}
}

// Zero keeps its documented meaning wherever it has one, so the value a caller
// left unset is filled in rather than refused.
func TestValidateZeroNumericOptionsUseDefaults(t *testing.T) {
	options := validNumericOptions()
	options.Threads = 0
	options.Retries = 0
	options.WarmUpTime = 0
	options.MaxRuntime = 0
	options.Timeout = 0
	options.MetricsPort = 0
	options.ServiceVersionWorkers = 0
	options.ServiceVersionTimeout = 0

	require.NoError(t, options.ValidateOptions())
	require.Equal(t, DefaultThreadsNum, options.Threads, "-c 0 uses the default")
	require.Equal(t, DefaultRetriesSynScan, options.Retries, "-retries 0 uses the default")
	require.Equal(t, 2, options.WarmUpTime, "-warm-up-time 0 uses the default")
	require.Zero(t, options.MaxRuntime, "-max-runtime 0 means no limit")
	require.Zero(t, options.MetricsPort, "-metrics-port 0 disables the endpoint")
	// -sV is off, so its worker and timeout values are not consulted.
	require.Zero(t, options.ServiceVersionWorkers)
	require.Zero(t, options.ServiceVersionTimeout)
}

// -mp 0 is the documented way to keep the endpoint off. It must not enable the
// stats endpoint, which passive mode then rejects as unsupported.
func TestMetricsPortZeroDoesNotEnableStats(t *testing.T) {
	options := validNumericOptions()
	options.MetricsPort = 0
	options.Passive = true
	options.enableMetricsIfPortSet(map[string]struct{}{"mp": {}})

	require.False(t, options.EnableProgressBar, "-mp 0 must leave the stats endpoint off")
	require.NoError(t, options.ValidateOptions(), "a passive scan with -mp 0 is valid")
}

// A negative -rate reached the limiter as uint(-1), which the uint32 it stores
// turned into a near-infinite budget, and a negative -c was clamped to an
// effectively unlimited worker pool. Both silently disabled the limit the flag
// was meant to set.
func TestValidateRejectsNegativeRateAndThreads(t *testing.T) {
	base := Options{
		Host:     []string{"example.com"},
		Rate:     1000,
		DnsOrder: "l",
		ScanType: ConnectScan,
	}

	t.Run("negative rate", func(t *testing.T) {
		o := base
		o.Rate = -1
		assert.ErrorContains(t, o.ValidateOptions(), "rate")
	})
	t.Run("negative threads", func(t *testing.T) {
		o := base
		o.Threads = -1
		assert.ErrorContains(t, o.ValidateOptions(), "threads")
	})
	t.Run("zero threads still means default", func(t *testing.T) {
		o := base
		o.Threads = 0
		assert.Nil(t, o.ValidateOptions())
	})
	t.Run("positive values still pass", func(t *testing.T) {
		o := base
		o.Threads = 4
		assert.Nil(t, o.ValidateOptions())
	})
}

func TestConfigureHostDiscoveryTwoPortThreshold(t *testing.T) {
	tests := []struct {
		name     string
		ports    string
		with     bool
		only     bool
		wantWith bool
		wantLog  bool
	}{
		{name: "one port turns host discovery off", ports: "80", with: true, wantWith: false, wantLog: true},
		{name: "two ports turn host discovery off", ports: "80,443", with: true, wantWith: false, wantLog: true},
		{name: "three ports keep host discovery", ports: "80,443,8080", with: true, wantWith: true, wantLog: false},
		{name: "two ports with host discovery off log nothing", ports: "80,443", with: false, wantWith: false, wantLog: false},
		{name: "only host discovery keeps host discovery on", ports: "80,443", with: true, only: true, wantWith: true, wantLog: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			gologger.DefaultLogger.SetWriter(captureWriter{buf: buf})
			gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
			t.Cleanup(func() {
				gologger.DefaultLogger.SetWriter(writer.NewCLI())
				gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
			})
			ports, err := parsePortsList(tc.ports)
			require.NoError(t, err)
			o := Options{WithHostDiscovery: tc.with, OnlyHostDiscovery: tc.only}
			o.configureHostDiscovery(ports)
			assert.Equal(t, tc.wantWith, o.WithHostDiscovery)
			if tc.wantLog {
				assert.Contains(t, buf.String(), "Host discovery disabled: no more than two ports were specified")
			} else {
				assert.NotContains(t, buf.String(), "Host discovery disabled")
			}
		})
	}
}
