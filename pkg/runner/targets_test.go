package runner

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/ipranger"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

func Test_AddTarget(t *testing.T) {
	ipranger, _ := ipranger.New()
	defer func() {
		if err := ipranger.Close(); err != nil {
			log.Printf("could not close ipranger: %s\n", err)
		}
	}()

	r := &Runner{
		options: &Options{},
		scanner: &scan.Scanner{IPRanger: ipranger},
	}

	// IPV6 Compressed should generate a warning
	err := r.AddTarget("::ffff:c0a8:101")
	require.Nil(t, err, "compressed ipv6 incorrectly parsed")

	// IPV6 Expanded (Shortened)
	err = r.AddTarget("0:0:0:0:0:ffff:c0a8:0101")
	require.Nil(t, err, "expanded shortened ipv6 incorrectly parsed")

	// IPV6 Expanded
	err = r.AddTarget("0000:0000:0000:0000:0000:ffff:c0a8:0101")
	require.Nil(t, err, "fully expanded ipv6 incorrectly parsed")

	// IPV4
	err = r.AddTarget("127.0.0.1")
	require.Nil(t, err, "ipv4 incorrectly parsed")

	// IPV4 cidr
	err = r.AddTarget("127.0.0.1/24")
	require.Nil(t, err, "ipv4 cidr incorrectly parsed")

	// todo: excluding due to api instability (https://github.com/projectdiscovery/asnmap/issues/198)
	// err = r.AddTarget("AS14421")
	// require.Nil(t, err, "ASN incorrectly parsed")
}

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":                    "example.com",
		"example.com:8080":               "example.com:8080",
		"127.0.0.1/24":                   "127.0.0.1/24",
		"https://example.com":            "example.com",
		"http://example.com/":            "example.com",
		"https://example.com:8443/a?b=c": "example.com:8443",
		"https://user:pw@example.com/x":  "example.com",
		"http://127.0.0.1:8080/path":     "127.0.0.1:8080",
		"http://[2001:db8::1]:8080/path": "[2001:db8::1]:8080",
		"https://[2001:db8::1]/":         "2001:db8::1",
		"://":                            "://",
	}
	for in, want := range cases {
		require.Equal(t, want, normalizeTarget(in), in)
	}
}

func Test_AddTargetURL(t *testing.T) {
	ipranger, _ := ipranger.New()
	defer func() { _ = ipranger.Close() }()

	r := &Runner{
		options: &Options{},
		scanner: &scan.Scanner{IPRanger: ipranger},
	}
	require.NoError(t, r.AddTarget("http://127.0.0.1:8080/login"))
	require.True(t, ipranger.Contains("127.0.0.1:8080"))
	require.NoError(t, r.AddTarget("https://127.0.0.2/"))
	require.True(t, ipranger.Contains("127.0.0.2"))
}

// TestLoadStreamsStdinBeforeEOF ensures stream mode scans a piped target while
// the producer is still writing. Buffering stdin into a file first would not
// deliver the target until the pipe closes.
func TestLoadStreamsStdinBeforeEOF(t *testing.T) {
	ipranger, err := ipranger.New()
	require.NoError(t, err)
	defer func() { _ = ipranger.Close() }()

	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	previous := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() {
		os.Stdin = previous
		_ = pr.Close()
	})

	r := &Runner{
		options:       &Options{Stream: true, Stdin: true, Threads: 1, InputReadTimeout: 30 * time.Second},
		scanner:       &scan.Scanner{IPRanger: ipranger, ListenHandler: &scan.ListenHandler{Phase: &scan.Phase{}}},
		streamChannel: make(chan Target),
	}
	done := make(chan error, 1)
	go func() { done <- r.Load() }()

	_, err = pw.Write([]byte("127.0.0.1\n"))
	require.NoError(t, err)
	select {
	case target := <-r.streamChannel:
		require.Equal(t, "127.0.0.1/32", target.Cidr)
	case <-time.After(2 * time.Second):
		t.Fatal("target must be streamed before stdin closes")
	}

	require.NoError(t, pw.Close())
	require.NoError(t, <-done)
}

// TestAddTargetPassiveStreamEmitsSingleRecord ensures that in passive stream
// mode an ip:port target with a configured port list emits only the ip:port
// record; the /32 fallback is derived in the passive loop, and a second record
// would duplicate the Shodan lookup for the same IP.
func TestAddTargetPassiveStreamEmitsSingleRecord(t *testing.T) {
	ipranger, err := ipranger.New()
	require.NoError(t, err)
	defer func() { _ = ipranger.Close() }()

	r := &Runner{
		options:       &Options{Stream: true, Passive: true, Ports: "443"},
		scanner:       &scan.Scanner{IPRanger: ipranger},
		streamChannel: make(chan Target, 2),
	}
	require.NoError(t, r.AddTarget("192.0.2.1:8080"))

	select {
	case target := <-r.streamChannel:
		require.Equal(t, "192.0.2.1", target.Ip)
		require.Equal(t, "8080", target.Port)
	default:
		t.Fatal("expected the ip:port record")
	}
	select {
	case target := <-r.streamChannel:
		t.Fatalf("passive mode must not emit a second record, got %+v", target)
	default:
	}
}

// TestAddTargetPassiveRegistersBareIP ensures passive ip:port targets register
// hostname metadata under the bare IP too, so results Shodan reports on other
// ports still recover the hostname.
func TestAddTargetPassiveRegistersBareIP(t *testing.T) {
	ipranger, err := ipranger.New()
	require.NoError(t, err)
	defer func() { _ = ipranger.Close() }()

	r := &Runner{
		options:       &Options{Stream: true, Passive: true},
		scanner:       &scan.Scanner{IPRanger: ipranger},
		streamChannel: make(chan Target, 1),
	}
	require.NoError(t, r.AddTarget("192.0.2.2:8443"))

	dt, ok := ipranger.Hosts.Get("192.0.2.2")
	require.True(t, ok, "bare-IP metadata must be registered for passive targets")
	require.Equal(t, "192.0.2.2", string(dt))
}

// TestAddTargetStreamPortsRegistersBareHost ensures that with a configured port
// list the bare-IP metadata holds the host without the input's port, so output
// does not print it with a second port appended.
func TestAddTargetStreamPortsRegistersBareHost(t *testing.T) {
	ipranger, err := ipranger.New()
	require.NoError(t, err)
	defer func() { _ = ipranger.Close() }()

	r := &Runner{
		options:       &Options{Stream: true, Passive: true, Ports: "443"},
		scanner:       &scan.Scanner{IPRanger: ipranger},
		streamChannel: make(chan Target, 1),
	}
	require.NoError(t, r.AddTarget("192.0.2.3:8443"))

	dt, ok := ipranger.Hosts.Get("192.0.2.3")
	require.True(t, ok)
	require.Equal(t, "192.0.2.3", string(dt))
}

// TestAddTargetHostPortUsesPortList ensures that a port list from any of the
// port flags is scanned for a host:port target, not only the one from -p.
func TestAddTargetHostPortUsesPortList(t *testing.T) {
	tests := map[string]struct {
		options  *Options
		wantAddr string
	}{
		"no port list": {options: &Options{}, wantAddr: "192.0.2.4:8443"},
		"ports":        {options: &Options{Ports: "443"}, wantAddr: "192.0.2.4"},
		"ports file":   {options: &Options{PortsFile: []string{"443"}}, wantAddr: "192.0.2.4"},
		"top ports":    {options: &Options{TopPorts: "100"}, wantAddr: "192.0.2.4"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ipranger, err := ipranger.New()
			require.NoError(t, err)
			defer func() { _ = ipranger.Close() }()

			r := &Runner{options: tt.options, scanner: &scan.Scanner{IPRanger: ipranger}}
			require.NoError(t, r.AddTarget("192.0.2.4:8443"))

			var got []string
			ipranger.Hosts.Scan(func(addr, _ []byte) error {
				got = append(got, string(addr))
				return nil
			})
			require.Equal(t, []string{tt.wantAddr}, got)
		})
	}
}

// TestAddTargetActiveStreamEmitsSingleRecord ensures that active stream mode
// scans either the port list or the port of a host:port target, never both.
func TestAddTargetActiveStreamEmitsSingleRecord(t *testing.T) {
	cidr := Target{Cidr: "192.0.2.5/32"}
	tests := map[string]struct {
		options *Options
		want    Target
	}{
		"no port list": {options: &Options{}, want: Target{Ip: "192.0.2.5", Port: "8443"}},
		"ports":        {options: &Options{Ports: "443"}, want: cidr},
		"ports file":   {options: &Options{PortsFile: []string{"443"}}, want: cidr},
		"top ports":    {options: &Options{TopPorts: "100"}, want: cidr},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ipranger, err := ipranger.New()
			require.NoError(t, err)
			defer func() { _ = ipranger.Close() }()

			tt.options.Stream = true
			r := &Runner{
				options:       tt.options,
				scanner:       &scan.Scanner{IPRanger: ipranger},
				streamChannel: make(chan Target, 2),
			}
			require.NoError(t, r.AddTarget("192.0.2.5:8443"))
			close(r.streamChannel)

			var got []Target
			for target := range r.streamChannel {
				got = append(got, target)
			}
			require.Equal(t, []Target{tt.want}, got)
		})
	}
}

// TestAddTargetHostPortHonorsExcludedPorts ensures that the port of a host:port
// target is not scanned when it is excluded, and that the host is not scanned on
// the default ports instead.
func TestAddTargetHostPortHonorsExcludedPorts(t *testing.T) {
	tests := map[string]struct {
		target  string
		ports   string
		exclude []string
		want    []string
	}{
		"port excluded":          {target: "192.0.2.6:8443", exclude: []string{"8443"}},
		"port in excluded range": {target: "192.0.2.6:8443", exclude: []string{"80", "8000-9000"}},
		"url port excluded":      {target: "https://192.0.2.6:8443/login", exclude: []string{"8443"}},
		"ipv6 port excluded":     {target: "[2001:db8::6]:8443", exclude: []string{"8443"}},
		"other port excluded":    {target: "192.0.2.6:8443", exclude: []string{"443"}, want: []string{"192.0.2.6:8443"}},
		"udp port excluded":      {target: "192.0.2.6:8443", exclude: []string{"u:8443"}, want: []string{"192.0.2.6:8443"}},
		"port list given":        {target: "192.0.2.6:8443", ports: "80,8443", exclude: []string{"8443"}, want: []string{"192.0.2.6/32"}},
		"url without port":       {target: "https://192.0.2.6/", exclude: []string{"443"}, want: []string{"192.0.2.6/32"}},
	}
	for name, tt := range tests {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", name, stream), func(t *testing.T) {
				logged := captureLog(t)
				r := newTestRunner(t, &Options{Ports: tt.ports, ExcludePorts: tt.exclude, Stream: stream})
				r.streamChannel = make(chan Target, 2)

				require.NoError(t, r.AddTarget(tt.target))
				close(r.streamChannel)

				var got []string
				if stream {
					for target := range r.streamChannel {
						got = append(got, target.Cidr+joinHostPort(target.Ip, target.Port))
					}
				} else {
					cidrs, hostPorts := r.getPreprocessedIps()
					for _, cidr := range cidrs {
						got = append(got, cidr.String())
					}
					got = append(got, hostPorts...)
				}
				require.Equal(t, tt.want, got)
				if len(tt.want) == 0 {
					require.Contains(t, logged.String(), "as port 8443 was excluded")
				} else {
					require.NotContains(t, logged.String(), "Skipping")
				}
			})
		}
	}
}

// TestAddTargetPassiveKeepsHostOfExcludedPort ensures that passive mode still
// looks up the host: its results are not limited to the port of the target, and
// excluded ports are removed from them later. Without Stream, which only the
// command line sets for Passive, the run is an active scan.
func TestAddTargetPassiveKeepsHostOfExcludedPort(t *testing.T) {
	r := newTestRunner(t, &Options{Passive: true, Stream: true, ExcludePorts: []string{"8443"}})
	r.streamChannel = make(chan Target, 2)
	require.NoError(t, r.AddTarget("192.0.2.6:8443"))
	close(r.streamChannel)
	require.Equal(t, Target{Ip: "192.0.2.6", Port: "8443"}, <-r.streamChannel)

	r = newTestRunner(t, &Options{Passive: true, ExcludePorts: []string{"8443"}})
	require.NoError(t, r.AddTarget("192.0.2.6:8443"))
	_, hostPorts := r.getPreprocessedIps()
	require.Empty(t, hostPorts)
}

func TestAddTargetExcludedIPNamesHost(t *testing.T) {
	buf := &bytes.Buffer{}
	gologger.DefaultLogger.SetWriter(captureWriter{buf: buf})
	t.Cleanup(func() { gologger.DefaultLogger.SetWriter(writer.NewCLI()) })

	r, err := NewRunner(&Options{ExcludeIps: "127.0.0.1"})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	require.NoError(t, r.AddTarget("127.0.0.1"))
	require.False(t, r.scanner.IPRanger.Contains("127.0.0.1"))
	require.Contains(t, buf.String(), "Skipping host 127.0.0.1 as it was excluded")
	require.NotContains(t, buf.String(), "invalid host")
}

// addressesOf lists every address of cidr.
func addressesOf(t *testing.T, cidr string) []string {
	t.Helper()
	ips, err := mapcidr.IPAddressesAsStream(cidr)
	require.NoError(t, err)
	var addresses []string
	for ip := range ips {
		addresses = append(addresses, ip)
	}
	return addresses
}

// scannedAddresses lists the addresses the scan loops probe for the targets
// added so far: every address of the target CIDRs that isExcluded keeps.
func scannedAddresses(t *testing.T, r *Runner) []string {
	t.Helper()
	_, targetsV4, targetsV6, _, err := r.GetTargetIps(r.getPreprocessedIps)
	require.NoError(t, err)
	var scanned []string
	for _, cidr := range append(targetsV4, targetsV6...) {
		for _, ip := range addressesOf(t, cidr.String()) {
			if !r.isExcluded(ip) {
				scanned = append(scanned, ip)
			}
		}
	}
	return scanned
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	gologger.DefaultLogger.SetWriter(captureWriter{buf: buf})
	t.Cleanup(func() { gologger.DefaultLogger.SetWriter(writer.NewCLI()) })
	return buf
}

// newTestRunner builds a runner that scans both IP versions.
func newTestRunner(t *testing.T, options *Options) *Runner {
	t.Helper()
	options.IPVersion = []string{"4", "6"}
	r, err := NewRunner(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestAddTargetCIDRScansOnlyAddressesNotExcluded(t *testing.T) {
	tests := map[string]struct {
		target  string
		exclude string
		want    []string
	}{
		"first address excluded": {
			target: "198.18.77.30/31", exclude: "198.18.77.30",
			want: []string{"198.18.77.31"},
		},
		"last address excluded": {
			target: "198.18.77.30/31", exclude: "198.18.77.31",
			want: []string{"198.18.77.30"},
		},
		"middle address excluded": {
			target: "198.18.77.28/30", exclude: "198.18.77.29",
			want: []string{"198.18.77.28", "198.18.77.30", "198.18.77.31"},
		},
		"first address of a wider cidr excluded": {
			target: "198.18.77.28/30", exclude: "198.18.77.28",
			want: []string{"198.18.77.29", "198.18.77.30", "198.18.77.31"},
		},
		"address the cidr is written with excluded": {
			target: "198.18.77.29/30", exclude: "198.18.77.29",
			want: []string{"198.18.77.28", "198.18.77.30", "198.18.77.31"},
		},
		"sub-range at the start excluded": {
			target: "198.18.77.0/26", exclude: "198.18.77.0/27",
			want: addressesOf(t, "198.18.77.32/27"),
		},
		"start excluded by several entries": {
			target: "198.18.77.0/26", exclude: "198.18.77.0/28,198.18.77.16/28,198.18.77.33",
			want: slices.DeleteFunc(addressesOf(t, "198.18.77.32/27"), func(ip string) bool { return ip == "198.18.77.33" }),
		},
		"ipv6 first address excluded": {
			target: "2001:db8::/126", exclude: "2001:db8::",
			want: []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"},
		},
		"ipv6 sub-range at the start excluded": {
			target: "2001:db8::/125", exclude: "2001:db8::/126",
			want: []string{"2001:db8::4", "2001:db8::5", "2001:db8::6", "2001:db8::7"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := newTestRunner(t, &Options{ExcludeIps: tt.exclude})

			require.NoError(t, r.AddTarget(tt.target))

			require.ElementsMatch(t, tt.want, scannedAddresses(t, r))
		})
	}
}

func TestAddTargetFullyExcludedCIDRIsNamedAndLeavesNoTargets(t *testing.T) {
	tests := map[string]struct {
		target  string
		exclude string
	}{
		"same cidr":                  {target: "198.18.77.40/32", exclude: "198.18.77.40/32"},
		"wider exclusion":            {target: "198.18.77.40/30", exclude: "198.18.77.0/24"},
		"covered by several entries": {target: "198.18.77.0/26", exclude: "198.18.77.0/27,198.18.77.32/27"},
		"ipv6 wider exclusion":       {target: "2001:db8::/126", exclude: "2001:db8::/64"},
		// the network policy accepts any IPv6 CIDR, so no split finds this one
		"ipv6 covered by several entries": {target: "2001:db8::/126", exclude: "2001:db8::/127,2001:db8::2/127"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logged := captureLog(t)
			r := newTestRunner(t, &Options{ExcludeIps: tt.exclude})

			require.NoError(t, r.AddTarget(tt.target))

			require.Contains(t, logged.String(), "Skipping host "+tt.target+" as it was excluded")
			require.NotContains(t, logged.String(), "invalid host")
			_, _, _, _, err := r.GetTargetIps(r.getPreprocessedIps)
			require.EqualError(t, err, "no valid ipv4 or ipv6 targets were found")
		})
	}
}

func TestAddTargetsCIDRWithExcludedFirstAddressKeepsOtherTargets(t *testing.T) {
	logged := captureLog(t)
	r := newTestRunner(t, &Options{ExcludeIps: "198.18.77.30"})

	require.NoError(t, r.addTargets(strings.NewReader("198.18.77.30/31\n198.18.77.40/31\n2001:db8::/127\n")))

	require.ElementsMatch(t, []string{
		"198.18.77.31", "198.18.77.40", "198.18.77.41", "2001:db8::", "2001:db8::1",
	}, scannedAddresses(t, r))
	require.NotContains(t, logged.String(), "invalid host")
}

// A library caller's deny list reaches the ranger, which splits the CIDR at
// 198.18.77.28. The rest must still be filtered at scan time.
func TestAddTargetCIDRSkipsCallerDenyListAddresses(t *testing.T) {
	r := newTestRunner(t, &Options{
		NetworkPolicyOptions: &networkpolicy.Options{DenyList: []string{"198.18.77.28", "198.18.77.31"}},
	})

	require.NoError(t, r.AddTarget("198.18.77.28/30"))

	require.ElementsMatch(t, []string{"198.18.77.29", "198.18.77.30"}, scannedAddresses(t, r))
}

// 0.0.0.0/8 is always excluded as non-unicast, so the whole IPv4 space
// starts with an excluded address.
func TestAddTargetWholeIPv4SpaceKeepsUnicastAddresses(t *testing.T) {
	r := newTestRunner(t, &Options{})

	require.NoError(t, r.AddTarget("0.0.0.0/0"))

	_, targetsV4, _, _, err := r.GetTargetIps(r.getPreprocessedIps)
	require.NoError(t, err)
	scanned := func(ip string) bool {
		for _, cidr := range targetsV4 {
			if cidr.Contains(net.ParseIP(ip)) {
				return !r.isExcluded(ip)
			}
		}
		return false
	}
	require.True(t, scanned("192.0.2.1"))
	require.True(t, scanned("203.0.113.1"))
	require.False(t, scanned("0.0.0.1"))
}

// The stream loop tracks each streamed CIDR in the ranger and scans its
// addresses that isExcluded keeps.
func TestAddTargetStreamCIDRWithExcludedFirstAddressStreamsTrackedParts(t *testing.T) {
	r := newTestRunner(t, &Options{ExcludeIps: "198.18.77.28", Stream: true})
	r.streamChannel = make(chan Target, 8)

	require.NoError(t, r.AddTarget("198.18.77.28/30"))
	close(r.streamChannel)

	var scanned []string
	for target := range r.streamChannel {
		require.NoError(t, r.scanner.IPRanger.Add(target.Cidr), target.Cidr)
		for _, ip := range addressesOf(t, target.Cidr) {
			if !r.isExcluded(ip) {
				scanned = append(scanned, ip)
			}
		}
	}
	require.ElementsMatch(t, []string{"198.18.77.29", "198.18.77.30", "198.18.77.31"}, scanned)
}

func TestAddTargetStreamFullyExcludedCIDRIsNamedAndNotStreamed(t *testing.T) {
	logged := captureLog(t)
	r := newTestRunner(t, &Options{ExcludeIps: "198.18.77.0/24", Stream: true})
	r.streamChannel = make(chan Target, 8)

	require.NoError(t, r.AddTarget("198.18.77.40/30"))
	close(r.streamChannel)

	require.Empty(t, r.streamChannel)
	require.Contains(t, logged.String(), "Skipping host 198.18.77.40/30 as it was excluded")
}

func TestAddTargetIgnoresExclusionsOfRunnerSharingNetworkPolicy(t *testing.T) {
	sharedPolicy := &networkpolicy.Options{}
	earlier, err := NewRunner(&Options{ExcludeIps: "192.0.2.10", NetworkPolicyOptions: sharedPolicy})
	require.NoError(t, err)
	defer earlier.Close() //nolint:errcheck

	r, err := NewRunner(&Options{NetworkPolicyOptions: sharedPolicy})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	require.NoError(t, r.AddTarget("192.0.2.10"))
	require.True(t, r.scanner.IPRanger.Contains("192.0.2.10"))
}
