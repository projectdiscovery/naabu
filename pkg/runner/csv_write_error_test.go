package runner

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/require"
)

var errDiskFull = errors.New("disk full")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errDiskFull }

// failAfter accepts the first n bytes then fails.
type failAfter struct {
	n   int
	buf bytes.Buffer
}

func (w *failAfter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.n {
		return 0, errDiskFull
	}
	return w.buf.Write(p)
}

func csvTestPorts() []*port.Port {
	return []*port.Port{{Port: 80, Protocol: protocol.TCP}, {Port: 443, Protocol: protocol.TCP}}
}

func TestWriteCsvOutputReportsWriteErrors(t *testing.T) {
	t.Run("with header and ports", func(t *testing.T) {
		err := WriteCsvOutput("h.example", "192.0.2.1", csvTestPorts(), false, false, "", true, nil, failingWriter{})
		require.ErrorIs(t, err, errDiskFull)
	})
	t.Run("without header", func(t *testing.T) {
		err := WriteCsvOutput("h.example", "192.0.2.1", csvTestPorts(), false, false, "", false, nil, failingWriter{})
		require.ErrorIs(t, err, errDiskFull)
	})
	t.Run("host without ports", func(t *testing.T) {
		err := WriteCsvOutput("h.example", "192.0.2.1", nil, false, false, "", false, nil, failingWriter{})
		require.ErrorIs(t, err, errDiskFull)
	})
	t.Run("with mac address", func(t *testing.T) {
		err := WriteCsvOutputWithMac("h.example", "192.0.2.1", "aa:bb:cc:dd:ee:ff", csvTestPorts(), false, false, "", true, nil, failingWriter{})
		require.ErrorIs(t, err, errDiskFull)
	})
	t.Run("failure after some rows were accepted", func(t *testing.T) {
		w := &failAfter{n: 1 << 20}
		require.NoError(t, WriteCsvOutput("h.example", "192.0.2.1", csvTestPorts(), false, false, "", true, nil, w))
		w = &failAfter{n: w.buf.Len() / 2}
		err := WriteCsvOutput("h.example", "192.0.2.1", csvTestPorts(), false, false, "", true, nil, w)
		require.ErrorIs(t, err, errDiskFull)
	})
}

func TestWriteCsvOutputSuccess(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, WriteCsvOutput("h.example", "192.0.2.1", csvTestPorts(), false, false, "", true, nil, &buf))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 3, "header plus one row per port")
}
