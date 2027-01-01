package runner

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/blackrock"
	"github.com/stretchr/testify/require"
)

func TestResumeKeepsExplicitZeroSeed(t *testing.T) {
	const (
		portCount  = 32
		resumeFrom = 16
	)
	ports := make([]int, 0, portCount)
	var portParts []string
	for i := 0; i < portCount; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		port := ln.Addr().(*net.TCPAddr).Port
		ports = append(ports, port)
		portParts = append(portParts, strconv.Itoa(port))
	}

	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	saved := NewResumeCfg()
	saved.Seed = 0
	saved.Index = resumeFrom
	require.NoError(t, saved.SaveResumeConfig())
	resumeCfg := NewResumeCfg()
	require.NoError(t, resumeCfg.ConfigureResume())

	options := &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             strings.Join(portParts, ","),
		ScanType:          ConnectScan,
		Rate:              1000,
		Retries:           1,
		Timeout:           500 * time.Millisecond,
		WarmUpTime:        1,
		SkipHostDiscovery: true,
		DisableStdout:     true,
		Resume:            true,
		ResumeCfg:         resumeCfg,
	}
	r, err := NewRunner(options)
	require.NoError(t, err)
	defer r.Close()

	require.NoError(t, r.RunEnumeration(t.Context()))

	expected := make(map[int]bool)
	b := blackrock.New(portCount, 0)
	for local := int64(resumeFrom); local < portCount; local++ {
		expected[ports[b.Shuffle(local)]] = true
	}
	got := make(map[int]bool)
	for hostResult := range r.scanner.ScanResults.GetIPsPorts() {
		for _, p := range hostResult.Ports {
			got[p.Port] = true
		}
	}
	require.Equal(t, expected, got)
}
