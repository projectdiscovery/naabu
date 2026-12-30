package runner

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/stretchr/testify/require"
)

// silentCaptureWriter mirrors writer.CLI: Silent lines go to stdout with a
// trailing newline, while other levels go to stderr.
type silentCaptureWriter struct {
	buf *bytes.Buffer
}

func (w silentCaptureWriter) Write(data []byte, level levels.Level) {
	if level != levels.LevelSilent {
		return
	}
	_, _ = w.buf.Write(data)
	_, _ = w.buf.WriteString("\n")
}

// Dead host rows and -port-state closed rows go to both stdout and -o through
// independent CSV writers. outputDeadHosts used the file header flag for its
// stdout buffer too, so -show-dead -csv -port-state -o <file> emitted a second
// header to stdout while the file had only one.
func TestDeadHostAndPortStateCSVHeader(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.csv")
	r := &Runner{
		options: &Options{
			CSV:           true,
			ShowDeadHosts: true,
			PortState:     true,
			Output:        out,
			IPVersion:     []string{"4"},
		},
		scanner: &scan.Scanner{HostDiscoveryResults: result.NewResult()},
	}
	r.scanner.HostDiscoveryResults.AddDeadHost("192.0.2.9")

	found := result.NewResult()
	found.AddClosedPort("192.0.2.10", &port.Port{Port: 22, Protocol: protocol.TCP})

	buf := &bytes.Buffer{}
	gologger.DefaultLogger.SetWriter(silentCaptureWriter{buf: buf})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	r.writeOutput(found, nil)

	header, err := (&Result{}).CSVHeaders(nil)
	require.NoError(t, err)

	parseCSV := func(t *testing.T, data string) [][]string {
		records, err := csv.NewReader(strings.NewReader(data)).ReadAll()
		require.NoError(t, err)
		return records
	}

	stdout := parseCSV(t, buf.String())
	fileBytes, err := os.ReadFile(out)
	require.NoError(t, err)
	file := parseCSV(t, string(fileBytes))

	for name, records := range map[string][][]string{"stdout": stdout, "file": file} {
		require.Len(t, records, 3, "%s should have one header, one dead host and one closed port row: %q", name, records)
		require.Equal(t, header, records[0], "%s must start with a single CSV header", name)
		require.NotEqual(t, header, records[1], "%s must not repeat the CSV header", name)
		require.NotEqual(t, header, records[2], "%s must not repeat the CSV header", name)
	}
}
