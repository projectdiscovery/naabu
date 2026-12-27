package scan

import (
	"net"
	"syscall"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConnectVerify(t *testing.T) {
	// The listener is opened before the first dial. Starting it inside a
	// goroutine raced that dial, and a failed listen left a nil listener whose
	// deferred Close then panicked the whole test binary (a second run of the
	// test could not bind the same fixed port, so -count=2 always panicked).
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })

	go func() {
		for {
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	openPort := l.Addr().(*net.TCPAddr).Port

	// A port nobody listens on, so verification has a port to drop.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := closed.Addr().(*net.TCPAddr).Port
	require.NoError(t, closed.Close())

	s, err := NewScanner(&Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	targetPorts := []*port.Port{
		{Port: openPort, Protocol: protocol.TCP},
		{Port: closedPort, Protocol: protocol.TCP},
	}
	wanted := []*port.Port{
		{Port: openPort, Protocol: protocol.TCP},
	}

	got := s.ConnectVerify("127.0.0.1", targetPorts)
	assert.EqualValues(t, wanted, got)
}

func TestIsRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	addr := l.Addr().String()
	assert.NoError(t, l.Close())

	_, err = net.Dial("tcp", addr)
	assert.True(t, IsRefused(err), "a dial to a closed local port is refused: %v", err)
	assert.False(t, IsRefused(nil))
	assert.False(t, IsRefused(syscall.ETIMEDOUT))
}
