package runner

import (
	"bytes"
	"log"
	"os"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/ipranger"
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
