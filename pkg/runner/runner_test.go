package runner

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/naabu/v2/pkg/fingerprint"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/routing"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/uncover/sources/agent/shodanidb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubRouter struct{ routing.Router }

// TestNewRunner tests the creation of a new Runner instance
func TestNewRunner(t *testing.T) {
	tests := []struct {
		name        string
		options     *Options
		wantErr     bool
		errContains string
		validate    func(t *testing.T, runner *Runner)
	}{
		{
			name: "valid options with default settings",
			options: &Options{
				Host:     []string{"example.com"},
				Ports:    "80,443",
				Timeout:  30 * time.Second,
				Retries:  3,
				Rate:     1000,
				ScanType: ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.Equal(t, 2, len(runner.scanner.Ports))

				expected := []string{"4", "6"}
				actual := []string(runner.options.IPVersion)
				assert.Equal(t, expected, actual)
				assert.NotNil(t, runner.dnsclient)
				assert.NotNil(t, runner.streamChannel)
				assert.NotNil(t, runner.unique)
			},
		},
		{
			name: "valid options with IPv6",
			options: &Options{
				Host:      []string{"example.com"},
				Ports:     "80,443",
				IPVersion: []string{"6"},
				Timeout:   30 * time.Second,
				ScanType:  ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.Contains(t, runner.options.IPVersion, "6")
				assert.Contains(t, runner.dnsclient.Options.QuestionTypes, dns.TypeAAAA)
			},
		},
		{
			name: "valid options with custom resolvers",
			options: &Options{
				Host:          []string{"example.com"},
				Ports:         "80,443",
				baseResolvers: []string{"8.8.8.8", "1.1.1.1"},
				ScanType:      ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.Equal(t, []string{"8.8.8.8", "1.1.1.1"}, runner.dnsclient.Options.BaseResolvers)
			},
		},
		{
			name: "invalid port",
			options: &Options{
				Host:     []string{"example.com"},
				Ports:    "99999",
				Timeout:  30 * time.Second,
				ScanType: ConnectScan,
			},
			wantErr:     true,
			errContains: "invalid port",
		},
		{
			name: "empty ports with top ports default",
			options: &Options{
				Host:     []string{"example.com"},
				Timeout:  30 * time.Second,
				ScanType: ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				ports, err := parsePortsList(NmapTop100)
				require.NoError(t, err)
				assert.Equal(t, len(ports), len(runner.scanner.Ports))
			},
		},
		{
			name: "host discovery disabled for single port",
			options: &Options{
				Host:     []string{"example.com"},
				Ports:    "80",
				ScanType: ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.False(t, runner.options.WithHostDiscovery)
			},
		},
		{
			name: "excluded IPs configuration",
			options: &Options{
				Host:       []string{"example.com"},
				Ports:      "80,443",
				ExcludeIps: "192.168.1.1,10.0.0.0/8",
				ScanType:   ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.NotNil(t, runner.scanner.IPRanger)
				// Verify excluded IPs are properly configured
				excluded, err := runner.parseExcludedIps(runner.options)
				require.NoError(t, err)
				assert.Contains(t, excluded, "192.168.1.1")
				assert.Contains(t, excluded, "10.0.0.0/8")
			},
		},
		{
			name: "proxy configuration",
			options: &Options{
				Host:      []string{"example.com"},
				Ports:     "80,443",
				Proxy:     "socks5://127.0.0.1:9050",
				ProxyAuth: "user:pass",
				ScanType:  ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.NotNil(t, runner.scanner)
			},
		},
		{
			name: "dns-order defaults to l when empty",
			options: &Options{
				Host:     []string{"example.com"},
				Ports:    "80",
				ScanType: ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.Equal(t, "l", runner.options.DnsOrder)
				assert.Nil(t, runner.dnsclientProxy)
			},
		},
		{
			name: "dns-order lp creates proxy dns client",
			options: &Options{
				Host:     []string{"example.com"},
				Ports:    "80",
				DnsOrder: "lp",
				Proxy:    "127.0.0.1:1080",
				ScanType: ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.Equal(t, "lp", runner.options.DnsOrder)
				assert.NotNil(t, runner.dnsclient)
				assert.NotNil(t, runner.dnsclientProxy)
			},
		},
		{
			name: "dns-order l with proxy does not create proxy dns client",
			options: &Options{
				Host:     []string{"example.com"},
				Ports:    "80",
				DnsOrder: "l",
				Proxy:    "127.0.0.1:1080",
				ScanType: ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.Equal(t, "l", runner.options.DnsOrder)
				assert.NotNil(t, runner.dnsclient)
				assert.Nil(t, runner.dnsclientProxy)
			},
		},
		{
			name: "enable progress bar",
			options: &Options{
				Host:              []string{"example.com"},
				Ports:             "80,443",
				EnableProgressBar: true,
				MetricsPort:       8080,
				ScanType:          ConnectScan,
			},
			wantErr: false,
			validate: func(t *testing.T, runner *Runner) {
				assert.NotNil(t, runner.stats)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner, err := NewRunner(tt.options)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
				return
			}

			require.NoError(t, err)
			require.NotNil(t, runner)
			require.NotNil(t, runner.scanner)
			require.NotNil(t, runner.options)

			if tt.validate != nil {
				tt.validate(t, runner)
			}

			if runner.stats != nil {
				err := runner.stats.Stop()
				if err != nil {
					t.Errorf("failed to stop stats: %v", err)
				}
			}
		})
	}
}

// TestRunnerClose tests the cleanup of resources
func TestRunnerClose(t *testing.T) {
	options := &Options{
		Host:     []string{"example.com"},
		Ports:    "80",
		Timeout:  30 * time.Second,
		Retries:  3,
		Rate:     1000,
		ScanType: ConnectScan,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	require.NotNil(t, runner)

	tmpfile, err := os.CreateTemp("", "naabu-test")
	require.NoError(t, err)
	require.NoError(t, tmpfile.Close())
	defer func() {
		if err := os.Remove(tmpfile.Name()); err != nil {
			log.Printf("could not remove test file: %s\n", err)
		}
	}()

	runner.targetsFile = tmpfile.Name()
	err = runner.Close()
	require.NoError(t, err)

	_, err = os.Stat(tmpfile.Name())
	assert.True(t, os.IsNotExist(err))
}

// TestRunnerOnReceive tests the result handling callback
func TestRunnerOnReceive(t *testing.T) {
	tests := []struct {
		name     string
		options  *Options
		input    *result.HostResult
		ipRanger map[string][]string
		validate func(t *testing.T, runner *Runner, input *result.HostResult)
	}{
		{
			name: "simple port result",
			options: &Options{
				IPVersion: []string{"4"},
				Host:      []string{"example.com"},
				Ports:     "80",
			},
			input: &result.HostResult{
				IP: "192.168.1.1",
				Ports: []*port.Port{
					{Port: 80, Protocol: protocol.TCP},
				},
			},
			ipRanger: map[string][]string{
				"192.168.1.1": {"example.com"},
			},
			validate: func(t *testing.T, runner *Runner, input *result.HostResult) {
				require.True(t, runner.scanner.ScanResults.HasIPsPorts())
				require.True(t, runner.scanner.ScanResults.IPHasPort(input.IP, input.Ports[0]))

				ipPort := net.JoinHostPort("192.168.1.1", "80")
				v, exists := runner.unique.Get(ipPort)
				require.NotNil(t, v, "Expected %s to be in unique cache", ipPort)
				require.True(t, exists == nil, "Expected no error getting %s from unique cache", ipPort)
			},
		},
		{
			name: "json output with cdn",
			options: &Options{
				IPVersion: []string{"4"},
				Host:      []string{"example.com"},
				Ports:     "80",
				JSON:      true,
				OutputCDN: true,
			},
			input: &result.HostResult{
				IP: "192.168.1.4",
				Ports: []*port.Port{
					{Port: 80, Protocol: protocol.TCP, TLS: true},
				},
			},
			ipRanger: map[string][]string{
				"192.168.1.4": {"cdn.example.com"},
			},
			validate: func(t *testing.T, runner *Runner, input *result.HostResult) {
				require.True(t, runner.scanner.ScanResults.HasIPsPorts())
				require.True(t, runner.scanner.ScanResults.IPHasPort(input.IP, input.Ports[0]))
			},
		},
		{
			name: "csv output with cdn",
			options: &Options{
				IPVersion: []string{"4"},
				Host:      []string{"example.com"},
				Ports:     "80",
				CSV:       true,
				OutputCDN: true,
			},
			input: &result.HostResult{
				IP: "192.168.1.5",
				Ports: []*port.Port{
					{Port: 80, Protocol: protocol.TCP, TLS: true},
				},
			},
			ipRanger: map[string][]string{
				"192.168.1.5": {"cdn2.example.com"},
			},
			validate: func(t *testing.T, runner *Runner, input *result.HostResult) {
				require.True(t, runner.scanner.ScanResults.HasIPsPorts())
				require.True(t, runner.scanner.ScanResults.IPHasPort(input.IP, input.Ports[0]))
			},
		},
		{
			name: "multiple ports result",
			options: &Options{
				IPVersion: []string{"4"},
				Host:      []string{"example.com"},
				Ports:     "80,443",
			},
			input: &result.HostResult{
				IP: "192.168.1.2",
				Ports: []*port.Port{
					{Port: 80, Protocol: protocol.TCP},
					{Port: 443, Protocol: protocol.TCP},
				},
			},
			ipRanger: map[string][]string{
				"192.168.1.2": {"example.com"},
			},
			validate: func(t *testing.T, runner *Runner, input *result.HostResult) {
				require.True(t, runner.scanner.ScanResults.HasIPsPorts())
				for _, p := range input.Ports {
					require.True(t, runner.scanner.ScanResults.IPHasPort(input.IP, p))
					ipPort := net.JoinHostPort("192.168.1.2", fmt.Sprint(p.Port))
					v, exists := runner.unique.Get(ipPort)
					require.NotNil(t, v, "Expected %s to be in unique cache", ipPort)
					require.True(t, exists == nil, "Expected no error getting %s from unique cache", ipPort)
				}
			},
		},
		{
			name: "ipv6 result with ipv6 option",
			options: &Options{
				IPVersion: []string{"6"},
				Host:      []string{"example.com"},
				Ports:     "80",
			},
			input: &result.HostResult{
				IP: "2001:db8::1",
				Ports: []*port.Port{
					{Port: 80, Protocol: protocol.TCP},
				},
			},
			ipRanger: map[string][]string{
				"2001:db8::1": {"example.com"},
			},
			validate: func(t *testing.T, runner *Runner, input *result.HostResult) {
				require.True(t, runner.scanner.ScanResults.HasIPsPorts())
				require.True(t, runner.scanner.ScanResults.IPHasPort(input.IP, input.Ports[0]))
				ipPort := net.JoinHostPort("2001:db8::1", "80")
				v, exists := runner.unique.Get(ipPort)
				require.NotNil(t, v, "Expected %s to be in unique cache", ipPort)
				require.True(t, exists == nil, "Expected no error getting %s from unique cache", ipPort)
			},
		},
		{
			name: "duplicate port result",
			options: &Options{
				IPVersion: []string{"4"},
				Host:      []string{"example.com"},
				Ports:     "80",
			},
			input: &result.HostResult{
				IP: "192.168.1.3",
				Ports: []*port.Port{
					{Port: 80, Protocol: protocol.TCP},
					{Port: 80, Protocol: protocol.TCP},
				},
			},
			ipRanger: map[string][]string{
				"192.168.1.3": {"example.com"},
			},
			validate: func(t *testing.T, runner *Runner, input *result.HostResult) {
				require.True(t, runner.scanner.ScanResults.HasIPsPorts())
				ipPort := net.JoinHostPort("192.168.1.3", "80")
				v, exists := runner.unique.Get(ipPort)
				require.NotNil(t, v, "Expected %s to be in unique cache", ipPort)
				require.True(t, exists == nil, "Expected no error getting %s from unique cache", ipPort)
				count := 0
				for range runner.scanner.ScanResults.GetIPsPorts() {
					count++
				}
				require.Equal(t, 1, count)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner, err := NewRunner(tt.options)
			require.NoError(t, err)

			for ip, hosts := range tt.ipRanger {
				err := runner.scanner.IPRanger.Add(ip)
				require.NoError(t, err)
				for _, host := range hosts {
					err = runner.scanner.IPRanger.AddHostWithMetadata(ip, host)
					require.NoError(t, err)
				}
			}

			if tt.name != "ipv6 result with ipv4 only option" {
				for _, p := range tt.input.Ports {
					runner.scanner.ScanResults.AddPort(tt.input.IP, p)
				}
			}

			runner.onReceive(tt.input)

			tt.validate(t, runner, tt.input)
		})
	}
}

// TestRunnerPickIP tests the IP selection from CIDR ranges
func TestRunnerPickIP(t *testing.T) {
	tests := []struct {
		name     string
		targets  []*net.IPNet
		index    int64
		expected string
	}{
		{
			name: "first ip in range",
			targets: []*net.IPNet{
				mustParseCIDR(t, "192.168.1.0/24"),
			},
			index:    0,
			expected: "192.168.1.0",
		},
		{
			name: "last ip in range",
			targets: []*net.IPNet{
				mustParseCIDR(t, "192.168.1.0/24"),
			},
			index:    255,
			expected: "192.168.1.255",
		},
		{
			name: "middle ip in range",
			targets: []*net.IPNet{
				mustParseCIDR(t, "192.168.1.0/24"),
			},
			index:    128,
			expected: "192.168.1.128",
		},
	}

	options := &Options{
		Host:     []string{"192.168.1.0/24"},
		Ports:    "80",
		Timeout:  30 * time.Second,
		Retries:  3,
		Rate:     1000,
		ScanType: ConnectScan,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := runner.PickIP(tt.targets, tt.index)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func mustParseCIDR(t *testing.T, s string) *net.IPNet {
	_, ipnet, err := net.ParseCIDR(s)
	require.NoError(t, err)
	return ipnet
}

// TestRunnerSetSourceIP tests setting source IP for scans
func TestRunnerSetSourceIP(t *testing.T) {
	tests := []struct {
		name      string
		sourceIP  string
		wantErr   bool
		errString string
	}{
		{
			name:     "valid ipv4",
			sourceIP: "192.168.1.1",
			wantErr:  false,
		},
		{
			name:     "valid ipv6",
			sourceIP: "2001:db8::1",
			wantErr:  false,
		},
		{
			name:      "invalid ip",
			sourceIP:  "invalid-ip",
			wantErr:   true,
			errString: "invalid source ip",
		},
	}

	options := &Options{
		Host:     []string{"example.com"},
		Ports:    "80",
		Timeout:  30 * time.Second,
		Retries:  3,
		Rate:     1000,
		ScanType: ConnectScan,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runner.SetSourceIP(tt.sourceIP)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errString)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestRunnerSetSourcePort tests setting source port for scans
func TestRunnerSetSourcePort(t *testing.T) {
	tests := []struct {
		name       string
		sourcePort string
		wantErr    bool
		errString  string
	}{
		{
			name:       "valid port",
			sourcePort: "1234",
			wantErr:    false,
		},
		{
			name:       "invalid port - too high",
			sourcePort: "65536",
			wantErr:    true,
			errString:  "invalid source port",
		},
		{
			name:       "invalid port - negative",
			sourcePort: "-1",
			wantErr:    true,
			errString:  "invalid source port",
		},
		{
			name:       "invalid port - not a number",
			sourcePort: "abc",
			wantErr:    true,
			errString:  "invalid source port",
		},
	}

	options := &Options{
		Host:     []string{"example.com"},
		Ports:    "80",
		Timeout:  30 * time.Second,
		Retries:  3,
		Rate:     1000,
		ScanType: ConnectScan,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runner.SetSourcePort(tt.sourcePort)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errString)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, runner.scanner.ListenHandler.Port, mustParsePort(t, tt.sourcePort))
		})
	}
}

func mustParsePort(t *testing.T, s string) int {
	port, err := net.LookupPort("tcp", s)
	require.NoError(t, err)
	return port
}

// TestRunnerCanIScanIfCDN tests CDN scanning restrictions
func TestRunnerCanIScanIfCDN(t *testing.T) {
	tests := []struct {
		name       string
		host       string
		port       *port.Port
		excludeCDN bool
		expected   bool
	}{
		{
			name:       "cdn excluded - port 80",
			host:       "cdn.example.com",
			port:       &port.Port{Port: 80},
			excludeCDN: true,
			expected:   true,
		},
		{
			name:       "cdn excluded - port 443",
			host:       "cdn.example.com",
			port:       &port.Port{Port: 443},
			excludeCDN: true,
			expected:   true,
		},
		{
			name:       "cdn excluded - other port",
			host:       "cdn.example.com",
			port:       &port.Port{Port: 8080},
			excludeCDN: true,
			expected:   false,
		},
		{
			name:       "cdn not excluded",
			host:       "cdn.example.com",
			port:       &port.Port{Port: 8080},
			excludeCDN: false,
			expected:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := &Options{
				Host:       []string{"example.com"},
				Ports:      "80",
				Timeout:    30 * time.Second,
				Retries:    3,
				Rate:       1000,
				ScanType:   ConnectScan,
				ExcludeCDN: tt.excludeCDN,
			}

			// Create a mock scanner with a mock CDN check function
			mockScanner, err := scan.NewScanner(&scan.Options{
				ExcludeCdn: tt.excludeCDN,
			})
			require.NoError(t, err)

			runner := &Runner{
				options: options,
				scanner: mockScanner,
			}

			result := runner.canIScanIfCDN(tt.host, tt.port)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestRunnerEnumeration tests the full enumeration flow
func TestRunnerEnumeration(t *testing.T) {
	tests := []struct {
		name     string
		options  *Options
		validate func(t *testing.T, runner *Runner)
	}{
		{
			name: "host discovery with syn scan",
			options: &Options{
				Host:                      []string{"192.168.1.0/30"},
				Ports:                     "80,443",
				ScanType:                  SynScan,
				IcmpEchoRequestProbe:      true,
				IcmpTimestampRequestProbe: true,
				TcpSynPingProbes:          []string{"80"},
				EnableProgressBar:         true,
				Retries:                   1,
				Rate:                      100,
				Timeout:                   time.Second * 5,
			},
			validate: func(t *testing.T, runner *Runner) {
				require.NotNil(t, runner.scanner)
				require.NotNil(t, runner.stats)
			},
		},
		{
			name: "connect scan with verification",
			options: &Options{
				Host:     []string{"127.0.0.1"},
				Ports:    "80",
				ScanType: ConnectScan,
				Verify:   true,
				Passive:  true,
			},
			validate: func(t *testing.T, runner *Runner) {
				require.NotNil(t, runner.scanner)
			},
		},
		{
			name: "scan with cdn exclusion",
			options: &Options{
				Host:       []string{"192.168.1.1"},
				Ports:      "80,443,8080",
				ScanType:   ConnectScan,
				ExcludeCDN: true,
				OutputCDN:  true,
			},
			validate: func(t *testing.T, runner *Runner) {
				require.NotNil(t, runner.scanner)
				require.True(t, runner.options.ExcludeCDN)
				require.True(t, runner.options.OutputCDN)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner, err := NewRunner(tt.options)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err = runner.RunEnumeration(ctx)
			if err != nil && !strings.Contains(err.Error(), "operation not permitted") {
				require.NoError(t, err)
			}

			tt.validate(t, runner)
			err = runner.Close()
			require.NoError(t, err)
		})
	}
}

// TestRunnerHostDiscovery tests host discovery methods
func TestRunnerHostDiscovery(t *testing.T) {
	options := &Options{
		Host:                        []string{"127.0.0.1"},
		Ports:                       "80,443",
		ScanType:                    ConnectScan,
		IcmpEchoRequestProbe:        false,
		IcmpTimestampRequestProbe:   false,
		IcmpAddressMaskRequestProbe: false,
		IPv6NeighborDiscoveryPing:   false,
		ArpPing:                     false,
		TcpSynPingProbes:            []string{"80"},
		TcpAckPingProbes:            []string{"443"},
		OnlyHostDiscovery:           true,
		Rate:                        100,
		Timeout:                     2 * time.Second,
		SkipHostDiscovery:           true,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)

	mockScanner := &scan.Scanner{
		ScanResults:          result.NewResult(),
		HostDiscoveryResults: result.NewResult(),
		ListenHandler: &scan.ListenHandler{
			Phase: &scan.Phase{},
		},
		IPRanger: runner.scanner.IPRanger,
	}

	runner.scanner = mockScanner

	runner.limiter = ratelimit.New(context.Background(), uint(options.Rate), time.Second)

	require.NotEmpty(t, options.TcpSynPingProbes)
	require.NotEmpty(t, options.TcpAckPingProbes)
	require.Equal(t, []string(options.TcpSynPingProbes), []string{"80"})
	require.Equal(t, []string(options.TcpAckPingProbes), []string{"443"})

	mockScanner.HostDiscoveryResults.AddIp("127.0.0.1")

	require.True(t, mockScanner.HostDiscoveryResults.HasIP("127.0.0.1"))

	if runner.limiter != nil {
		runner.limiter.Stop()
	}
	err = runner.Close()
	require.NoError(t, err)
}

func TestWaitServiceDetectionReusableAcrossRuns(t *testing.T) {
	r := &Runner{}
	// Two consecutive scans on the same Runner (SDK reuse). Each run sets up a
	// fresh queue + forwarder + drain goroutine the way initServiceDetection
	// does; the second run must not deadlock waiting on fpDone.
	for i := 0; i < 2; i++ {
		r.fpQueue = newFpQueue()
		r.fpTargetCh = make(chan fingerprint.Target, 1)
		r.fpDone = make(chan struct{})
		go func(q *fpQueue, ch chan fingerprint.Target) {
			for {
				tgt, ok := q.pop()
				if !ok {
					close(ch)
					return
				}
				ch <- tgt
			}
		}(r.fpQueue, r.fpTargetCh)
		go func(ch chan fingerprint.Target, done chan struct{}) {
			for range ch {
			}
			close(done)
		}(r.fpTargetCh, r.fpDone)

		got := make(chan struct{})
		go func() {
			r.waitServiceDetection(result.NewResult())
			close(got)
		}()
		select {
		case <-got:
		case <-time.After(2 * time.Second):
			t.Fatalf("run %d: waitServiceDetection deadlocked on reuse", i)
		}
		require.Nil(t, r.fpQueue, "fpQueue must be cleared so the next run can recreate it")
		require.Nil(t, r.fpTargetCh, "fpTargetCh must be cleared so the next run can recreate it")
	}
}

func TestWaitServiceDetectionStoresServices(t *testing.T) {
	svc := &port.Service{Name: "http"}
	r := &Runner{
		fpQueue:    newFpQueue(),
		fpDone:     make(chan struct{}),
		fpServices: map[string]*port.Service{"192.0.2.1:80": svc},
	}
	close(r.fpDone)

	res := result.NewResult()
	res.AddPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})
	r.waitServiceDetection(res)

	hostResult := <-res.GetIPsPorts()
	require.Len(t, hostResult.Ports, 1)
	require.Equal(t, svc, hostResult.Ports[0].Service)
}

func TestOnReceiveKeepsUnseenPortsOnPartialDuplicate(t *testing.T) {
	runner := newConnectRunner(t)
	runner.options.DisableStdout = true

	ip := "192.168.1.10"
	// First event records port 80.
	runner.onReceive(&result.HostResult{IP: ip, Ports: []*port.Port{{Port: 80, Protocol: protocol.TCP}}})
	require.True(t, runner.unique.Has(net.JoinHostPort(ip, "80")), "port 80 must be recorded")

	// Second event mixes an already-seen port (80) with a new one (443).
	// The duplicate must not cause the new port to be dropped.
	runner.onReceive(&result.HostResult{IP: ip, Ports: []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
		{Port: 443, Protocol: protocol.TCP},
	}})
	require.True(t, runner.unique.Has(net.JoinHostPort(ip, "443")), "new port 443 must still be recorded despite the leading duplicate")
}

// The same port open on TCP and UDP (-p 53,u:53) is two results: the UDP one
// must not be dropped from stdout as a duplicate of the TCP one.
func TestOnReceiveKeepsTCPAndUDPOnSamePort(t *testing.T) {
	buf := &bytes.Buffer{}
	gologger.DefaultLogger.SetWriter(captureWriter{buf: buf})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	runner := newConnectRunner(t)
	runner.options.JSON = true

	ip := "192.168.1.10"
	runner.onReceive(&result.HostResult{IP: ip, Ports: []*port.Port{{Port: 53, Protocol: protocol.TCP}}})
	runner.onReceive(&result.HostResult{IP: ip, Ports: []*port.Port{{Port: 53, Protocol: protocol.UDP}}})

	require.Contains(t, buf.String(), `"protocol":"tcp"`)
	require.Contains(t, buf.String(), `"protocol":"udp"`)
}

// TestOnReceiveTLSCheckedReflectsScanPath guards against feeding the
// fingerprint engine a false "TLS already checked" signal. TLSChecked must
// only be true when the port genuinely went through scan.ConnectPort's TLS
// handshake (the CONNECT-scan path) - raw SYN scanning and passive
// (Shodan-sourced) results never open a real connection, so p.TLS is just
// its unset zero value there, not a confirmed "not TLS".
func TestOnReceiveTLSCheckedReflectsScanPath(t *testing.T) {
	origRouter := scan.PkgRouter
	origPriv := privileges.IsPrivileged
	defer func() {
		scan.PkgRouter = origRouter
		privileges.IsPrivileged = origPriv
	}()
	scan.PkgRouter = stubRouter{}
	privileges.IsPrivileged = true

	tests := []struct {
		name        string
		scanType    string
		passive     bool
		wantChecked bool
	}{
		{"syn scan never performs a real TLS check", SynScan, false, false},
		{"connect scan performs a real TLS check", ConnectScan, false, true},
		{"passive results are never TLS-checked even on connect scan type", ConnectScan, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := newConnectRunner(t)
			runner.options.ScanType = tt.scanType
			runner.options.Passive = tt.passive
			runner.fpQueue = newFpQueue()

			runner.onReceive(&result.HostResult{
				IP:    "192.168.1.77",
				Ports: []*port.Port{{Port: 443, Protocol: protocol.TCP}},
			})

			tgt, ok := runner.fpQueue.pop()
			require.True(t, ok, "port must have been queued for fingerprinting")
			require.Equal(t, tt.wantChecked, tgt.TLSChecked)
			require.False(t, tgt.TLSDetected, "p.TLS was never set to true on this path")
		})
	}
}

func TestHostsForIPNoStoreFastPath(t *testing.T) {
	options := &Options{
		Host:      []string{"192.168.1.0/24"},
		Ports:     "80",
		ScanType:  ConnectScan,
		IPVersion: []string{"4"},
	}
	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() { _ = runner.Close() }()
	require.NoError(t, runner.Load())

	// Pure CIDR input must not flag hostname mapping.
	require.False(t, runner.hasHostnames.Load(), "pure CIDR input must not set hasHostnames")

	// Fast path returns the IP directly without consulting the store, even for
	// an IP never added to the ranger.
	dt, err := runner.hostsForIP("203.0.113.7")
	require.NoError(t, err)
	require.Equal(t, []string{"203.0.113.7"}, dt)

	// recoverHostnames is a no-op on the fast path.
	in := []string{"203.0.113.7"}
	runner.recoverHostnames("203.0.113.7", []*port.Port{{Port: 80, Protocol: protocol.TCP}}, in)
	require.Equal(t, []string{"203.0.113.7"}, in)
}

func TestHostsForIPUsesStoreWhenHostnames(t *testing.T) {
	options := &Options{
		Host:      []string{"192.168.1.0/24"},
		Ports:     "80",
		ScanType:  ConnectScan,
		IPVersion: []string{"4"},
	}
	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() { _ = runner.Close() }()
	require.NoError(t, runner.Load())

	// Simulate a hostname-bearing scan and the corresponding store entries.
	runner.hasHostnames.Store(true)
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.7", "example.com"))
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.7:80", "example.com:80"))

	dt, err := runner.hostsForIP("203.0.113.7")
	require.NoError(t, err)
	require.Contains(t, dt, "example.com")

	// ip:port recovery rewrites a bare IP with the recorded hostname.
	rec := []string{"203.0.113.7"}
	runner.recoverHostnames("203.0.113.7", []*port.Port{{Port: 80, Protocol: protocol.TCP}}, rec)
	require.Equal(t, []string{"example.com"}, rec)
}

// TestRecoverHostnamesBareIPFallback ensures that a passive result reported
// on a port with no registered ip:port metadata still recovers the hostname
// via the bare-IP key.
func TestRecoverHostnamesBareIPFallback(t *testing.T) {
	options := &Options{
		Host:      []string{"192.168.1.0/24"},
		Ports:     "80",
		ScanType:  ConnectScan,
		IPVersion: []string{"4"},
	}
	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() { _ = runner.Close() }()
	require.NoError(t, runner.Load())

	runner.hasHostnames.Store(true)
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.9", "example.com:8443"))

	rec := []string{"203.0.113.9"}
	runner.recoverHostnames("203.0.113.9", []*port.Port{{Port: 443, Protocol: protocol.TCP}}, rec)
	require.Equal(t, []string{"example.com"}, rec)
}

// TestRecoverHostnamesCommaJoined ensures comma-joined metadata from several
// inputs resolving to the same key yields the first hostname without its port,
// for both the ip:port key and the bare-IP fallback.
func TestRecoverHostnamesCommaJoined(t *testing.T) {
	options := &Options{
		Host:      []string{"192.168.1.0/24"},
		Ports:     "80",
		ScanType:  ConnectScan,
		IPVersion: []string{"4"},
	}
	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() { _ = runner.Close() }()
	require.NoError(t, runner.Load())

	runner.hasHostnames.Store(true)
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.10:80", "a.com:80"))
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.10:80", "b.com:80"))
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.11", "a.com:8443"))
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.11", "b.com:8443"))

	rec := []string{"203.0.113.10"}
	runner.recoverHostnames("203.0.113.10", []*port.Port{{Port: 80, Protocol: protocol.TCP}}, rec)
	require.Equal(t, []string{"a.com"}, rec)

	rec = []string{"203.0.113.11"}
	runner.recoverHostnames("203.0.113.11", []*port.Port{{Port: 443, Protocol: protocol.TCP}}, rec)
	require.Equal(t, []string{"a.com"}, rec)
}

// TestRecoverHostnamesKeepsIPEntry ensures that when a hostname and its IP are
// both targets, recovery does not rewrite the IP entry into the hostname that
// is already present.
func TestRecoverHostnamesKeepsIPEntry(t *testing.T) {
	options := &Options{
		Host:      []string{"192.168.1.0/24"},
		Ports:     "80",
		ScanType:  ConnectScan,
		IPVersion: []string{"4"},
	}
	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() { _ = runner.Close() }()
	require.NoError(t, runner.Load())

	runner.hasHostnames.Store(true)
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.12", "example.com"))
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.12", "203.0.113.12"))
	require.NoError(t, runner.scanner.IPRanger.AddHostWithMetadata("203.0.113.12:80", "example.com:80"))

	// bare-IP fallback (no ip:port key for 443)
	dt, err := runner.hostsForIP("203.0.113.12")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"example.com", "203.0.113.12"}, dt)
	runner.recoverHostnames("203.0.113.12", []*port.Port{{Port: 443, Protocol: protocol.TCP}}, dt)
	require.ElementsMatch(t, []string{"example.com", "203.0.113.12"}, dt)

	// ip:port key
	dt, err = runner.hostsForIP("203.0.113.12")
	require.NoError(t, err)
	runner.recoverHostnames("203.0.113.12", []*port.Port{{Port: 80, Protocol: protocol.TCP}}, dt)
	require.ElementsMatch(t, []string{"example.com", "203.0.113.12"}, dt)
}

func TestFinalJSONCSVToStdout(t *testing.T) {
	cases := []struct {
		name string
		opts *Options
		want bool
	}{
		{"plain live", &Options{JSON: false, CSV: false}, false},
		{"json live", &Options{JSON: true}, false},
		{"csv live", &Options{CSV: true}, false},
		{"service version json", &Options{JSON: true, ServiceVersion: true}, true},
		{"service version plain", &Options{ServiceVersion: true}, true},
		{"nmap json deferred", &Options{JSON: true, NmapCLI: "nmap -sV"}, true},
		{"nmap csv deferred", &Options{CSV: true, NmapCLI: "nmap -sV"}, true},
		{"nmap without json/csv", &Options{NmapCLI: "nmap -sV"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{options: tc.opts}
			require.Equal(t, tc.want, r.finalJSONCSVToStdout())
		})
	}
}

// TestRunnerGetIPs tests IP preprocessing methods
func TestRunnerGetIPs(t *testing.T) {
	options := &Options{
		Host:      []string{"192.168.1.0/24"},
		Ports:     "80,443",
		ScanType:  ConnectScan,
		IPVersion: []string{"4", "6"},
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() {
		err := runner.Close()
		require.NoError(t, err)
	}()

	err = runner.Load()
	require.NoError(t, err, "Failed to load targets")

	cidrs, ipsWithPort := runner.getPreprocessedIps()
	require.NotEmpty(t, cidrs, "Expected non-empty CIDRs")
	require.Empty(t, ipsWithPort, "Expected empty ipsWithPort initially")

	err = runner.scanner.IPRanger.AddHostWithMetadata("192.168.1.2:80", "example.com")
	require.NoError(t, err)

	cidrs, ipsWithPort = runner.getPreprocessedIps()
	require.NotEmpty(t, cidrs, "Expected non-empty CIDRs")
	require.NotEmpty(t, ipsWithPort, "Expected non-empty ipsWithPort after adding host with port")
	require.Contains(t, ipsWithPort, "192.168.1.2:80", "Expected to find added IP:port combination")

	runner.scanner.HostDiscoveryResults.AddIp("192.168.1.1")
	cidrs, ipsWithPort = runner.getHostDiscoveryIps()
	require.NotEmpty(t, cidrs, "Expected non-empty CIDRs from host discovery")
	require.NotEmpty(t, ipsWithPort, "Expected non-empty ipsWithPort from host discovery")

	targets, targetsV4, targetsV6, targetsWithPort, err := runner.GetTargetIps(runner.getPreprocessedIps)
	require.NoError(t, err, "Expected no error from GetTargetIps")
	require.NotEmpty(t, targets, "Expected non-empty targets")
	require.NotEmpty(t, targetsV4, "Expected non-empty IPv4 targets")
	require.Empty(t, targetsV6, "Expected empty IPv6 targets as none were added")
	require.NotEmpty(t, targetsWithPort, "Expected non-empty targetsWithPort")
	require.Contains(t, targetsWithPort, "192.168.1.2:80", "Expected to find added IP:port combination in targets")

	found := false
	for _, target := range targetsV4 {
		if target.String() == "192.168.1.0/24" {
			found = true
			break
		}
	}
	require.True(t, found, "Expected to find the CIDR range 192.168.1.0/24 in targetsV4")
}

// TestRunnerConnectVerification tests port verification
func TestRunnerConnectVerification(t *testing.T) {
	options := &Options{
		Host:     []string{"127.0.0.1"},
		Ports:    "80,443",
		ScanType: ConnectScan,
		Rate:     100,
		Verify:   true,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)

	ports := []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
		{Port: 443, Protocol: protocol.TCP},
	}
	for _, p := range ports {
		runner.scanner.ScanResults.AddPort("127.0.0.1", p)
	}

	runner.ConnectVerification()
	require.NotNil(t, runner.scanner.ScanResults)

	count := 0
	for range runner.scanner.ScanResults.GetIPsPorts() {
		count++
	}
	require.Equal(t, 1, count)
}

func TestConcurrentSYNScans(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Test requires root privileges")
	}

	targets := []string{"127.0.0.1", "localhost", "scanme.sh"}
	numGoroutines := runtime.NumCPU()

	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	errChan := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return // Stop if context is cancelled
			default:
			}

			options := &Options{
				Host:     []string{target},
				ScanType: SynScan,
				Ports:    "80,443,8080",
				Retries:  5,
				Verbose:  false,
				Silent:   true,
			}

			naabuRunner, err := NewRunner(options)
			if err != nil {
				t.Logf("Error creating runner for %s: %v", target, err)
				errChan <- fmt.Errorf("runner creation failed for %s: %w", target, err)
				return
			}

			defer func() {
				closeErr := naabuRunner.Close()
				if closeErr != nil {
					t.Logf("Error closing runner for %s: %v", target, closeErr)
				}
			}()

			runErr := naabuRunner.RunEnumeration(ctx)
			if runErr != nil {
				errChan <- fmt.Errorf("enumeration failed for %s: %w", target, runErr)
			}
		}(targets[i%len(targets)]) // cycle thru targets
	}

	wg.Wait()
	close(errChan)

	for err := range errChan {
		t.Error(err)
	}
}

func TestNewRunner_ScanTypeSyncAfterFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The fallback is triggered by raw capture failing on a bogus interface.
		// Windows CI has npcap and resolves capture independently of the given
		// name, so raw infra comes up and no fallback happens. The fallback
		// propagation itself is platform independent and covered on linux/macos.
		t.Skip("raw capture availability and interface handling differ on windows")
	}
	origRouter := scan.PkgRouter
	origPriv := privileges.IsPrivileged
	origIface := scan.NetworkInterface
	defer func() {
		scan.PkgRouter = origRouter
		privileges.IsPrivileged = origPriv
		scan.NetworkInterface = origIface
	}()

	// Force the fallback: privileged SYN scan whose raw infrastructure cannot
	// come up (bogus capture interface) -> Acquire errors -> connect fallback.
	scan.PkgRouter = origRouter
	if scan.PkgRouter == nil {
		scan.PkgRouter = stubRouter{}
	}
	privileges.IsPrivileged = true
	scan.NetworkInterface = "naabu-nonexistent-iface0"

	options := &Options{
		Host:     []string{"127.0.0.1"},
		Ports:    "80",
		ScanType: SynScan,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer runner.Close() //nolint:errcheck

	assert.Equal(t, ConnectScan, runner.options.ScanType,
		"runner options should reflect connect scan after fallback from syn")
	assert.Equal(t, ConnectScan, runner.scanner.ScanType,
		"scanner should reflect connect scan after fallback from syn")
}

func TestNewRunner_ConnectScanPreserved(t *testing.T) {
	options := &Options{
		Host:     []string{"127.0.0.1"},
		Ports:    "80",
		ScanType: ConnectScan,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() {
		err := runner.Close()
		require.NoError(t, err)
	}()

	assert.Equal(t, ConnectScan, runner.options.ScanType)
	assert.Equal(t, ConnectScan, runner.scanner.ScanType)
}

func TestNewRunner_ScanTypeSyncMatchesScanner(t *testing.T) {
	options := &Options{
		Host:     []string{"127.0.0.1"},
		Ports:    "80",
		ScanType: ConnectScan,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer runner.Close() //nolint:errcheck

	assert.Equal(t, runner.scanner.ScanType, runner.options.ScanType,
		"runner options and scanner scan type should always match")
}

// TestExcludedHostPortTargetIsNotScanned ensures that a host:port target whose
// port is excluded is left out while the other targets are scanned.
func TestExcludedHostPortTargetIsNotScanned(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			// both ports are open, so each one that is scanned is in the results
			var targets []string
			var ports []*port.Port
			for range 2 {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer ln.Close() //nolint:errcheck
				targets = append(targets, ln.Addr().String())
				ports = append(ports, &port.Port{Port: ln.Addr().(*net.TCPAddr).Port, Protocol: protocol.TCP})
			}

			r, err := NewRunner(&Options{
				Host:         targets,
				ExcludePorts: []string{strconv.Itoa(ports[1].Port)},
				ScanType:     ConnectScan,
				Stream:       stream,
				Rate:         100,
				Timeout:      time.Second,
			})
			require.NoError(t, err)
			defer func() { _ = r.Close() }()
			require.NoError(t, r.RunEnumeration(context.Background()))

			require.True(t, r.scanner.ScanResults.IPHasPort("127.0.0.1", ports[0]))
			require.False(t, r.scanner.ScanResults.IPHasPort("127.0.0.1", ports[1]))
		})
	}
}

// TestStreamSkipsExcludedIps verifies that both stream code paths drop the ips
// of a CIDR target that match the exclude list instead of probing them.
func TestStreamSkipsExcludedIps(t *testing.T) {
	t.Run("active", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer ln.Close() //nolint:errcheck
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		listenPort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

		// the run without an exclude list proves 127.0.0.1 is reachable, so its
		// absence from the second run can only come from the exclusion.
		for _, tc := range []struct {
			excludeIps string
			wantOpen   bool
		}{
			{excludeIps: "", wantOpen: true},
			{excludeIps: "127.0.0.1", wantOpen: false},
		} {
			r, err := NewRunner(&Options{
				Host:       []string{"127.0.0.0/30"},
				ExcludeIps: tc.excludeIps,
				Ports:      listenPort,
				ScanType:   ConnectScan,
				Stream:     true,
				Rate:       100,
				Timeout:    time.Second,
			})
			require.NoError(t, err)
			require.NoError(t, r.RunEnumeration(context.Background()))
			require.Equal(t, tc.wantOpen, r.scanner.ScanResults.HasIP("127.0.0.1"), "exclude list %q", tc.excludeIps)
			require.NoError(t, r.Close())
		}
	})

	t.Run("passive", func(t *testing.T) {
		var (
			mu        sync.Mutex
			requested []string
		)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			mu.Lock()
			requested = append(requested, strings.TrimPrefix(req.URL.Path, "/"))
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ports":[80]}`))
		}))
		defer ts.Close()
		originalURL := shodanidb.URL
		shodanidb.URL = ts.URL + "/%s"
		defer func() { shodanidb.URL = originalURL }()

		r, err := NewRunner(&Options{
			Host:       []string{"10.0.0.0/29"},
			ExcludeIps: "10.0.0.0/30",
			ScanType:   ConnectScan,
			Stream:     true,
			Passive:    true,
			Rate:       100,
		})
		require.NoError(t, err)
		require.NoError(t, r.RunEnumeration(context.Background()))
		require.NoError(t, r.Close())

		require.ElementsMatch(t, []string{"10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}, requested,
			"excluded ips must not be looked up")
	})
}
