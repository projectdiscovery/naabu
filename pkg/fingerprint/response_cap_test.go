package fingerprint

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReadResponseWithEarlyMatchCapsSize(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()

	const total = 1 << 20 // 1 MiB
	payload := bytes.Repeat([]byte("A"), total)
	go func() {
		defer func() { _ = server.Close() }()
		for off := 0; off < len(payload); {
			n, err := server.Write(payload[off:])
			if err != nil {
				return
			}
			off += n
		}
	}()

	e := &Engine{}
	resp, closedEarly := e.readResponseWithEarlyMatch(client, 200*time.Millisecond, nil)
	require.False(t, closedEarly)
	require.LessOrEqual(t, len(resp), 64*1024, "probe response exceeded 64 KiB cap (got %d bytes)", len(resp))
}
