package fingerprint

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/stretchr/testify/require"
)

// rpcCheckProbe is Nmap's RPCCheck probe with its generic ONC RPC matches,
// which label every RPC reply rpcbind.
const rpcCheckProbe = `Probe TCP RPCCheck q|\x80\0\0\x28\x72\xFE\x1D\x13\0\0\0\0\0\0\0\x02\0\x01\x86\xA0\0\x01\x97\x7C\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0|
rarity 4
ports 111,2049
match rpcbind m|^\x80\0\0.\x72\xfe\x1d\x13\0\0\0\x01\0\0\0\0\0\0\0[\x00-\x03\x06]|
match rpcbind m|^\x80\0\0.\x72\xfe\x1d\x13\0\0\0\x01\0\0\0\x01\0\0\0\x01\0\0\0[\x00-\x07]|
`

// nmapRPCHead is the start of Nmap's nmap-rpc file.
const nmapRPCHead = `#
rpcbind		100000	portmap sunrpc rpcbind pmapprog	# portmapper
rstatd		100001	rstat rup perfmeter rstat_svc rstatprog	# remote stats
rusersd		100002	rusers rusersprog	# remote users
nfs		100003	nfsprog nfsd	# nfs
ypserv		100004	ypprog	# yellow pages (NIS)
mountd		100005	mount showmount mountprog	# mount demon
`

const (
	rpcTargetIP         = "192.0.2.1"
	nfsPort             = 2049
	nonstandardNFSPort  = 32049
	portmapperPort      = 111
	nonstandardRPCPort  = 32005
	programPortmapper   = 100000
	programNFS          = 100003
	programMountd       = 100005
	programNotInNmapRPC = 0x5FFFFFFF // transient range, absent from nmap-rpc
)

// rpcEndpoint is a synthetic ONC RPC server at the dial boundary. A served
// program rejects the unsupported version with PROG_MISMATCH and its version
// range; other programs get PROG_UNAVAIL. answer, when set, gives the
// accept_stat words for every call instead. verifier is sent as an AUTH_SHORT
// verifier. With deny, every call gets MSG_DENIED (AUTH_ERROR). With replies
// set, each connection answers that many calls and leaves the next one
// unanswered, signalling stalled.
type rpcEndpoint struct {
	programs map[uint32][2]uint32
	answer   func(program uint32) []uint32
	verifier []byte
	deny     bool
	replies  int
	stalled  chan struct{}
}

func (ep *rpcEndpoint) acceptStat(program uint32) []uint32 {
	if ep.answer != nil {
		return ep.answer(program)
	}
	if versions, served := ep.programs[program]; served {
		return []uint32{2, versions[0], versions[1]} // PROG_MISMATCH
	}
	return []uint32{1} // PROG_UNAVAIL
}

func appendWords(b []byte, words ...uint32) []byte {
	for _, word := range words {
		b = binary.BigEndian.AppendUint32(b, word)
	}
	return b
}

func (ep *rpcEndpoint) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go ep.serve(server)
	return client, nil
}

func (ep *rpcEndpoint) serve(conn net.Conn) {
	defer conn.Close() //nolint:errcheck
	for answered := 0; ; answered++ {
		var mark [4]byte
		if _, err := io.ReadFull(conn, mark[:]); err != nil {
			return
		}
		call := make([]byte, binary.BigEndian.Uint32(mark[:])&0x7fffffff)
		if _, err := io.ReadFull(conn, call); err != nil || len(call) < 16 {
			return
		}
		if ep.replies > 0 && answered == ep.replies {
			select {
			case ep.stalled <- struct{}{}:
			default:
			}
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		xid, program := binary.BigEndian.Uint32(call), binary.BigEndian.Uint32(call[12:])
		reply := appendWords(nil, xid, 1) // REPLY
		if ep.deny {
			reply = appendWords(reply, 1, 1, 1) // MSG_DENIED, AUTH_ERROR, AUTH_BADCRED
		} else {
			flavor := uint32(0) // AUTH_NONE
			if len(ep.verifier) > 0 {
				flavor = 2 // AUTH_SHORT
			}
			reply = appendWords(reply, 0, flavor, uint32(len(ep.verifier))) // MSG_ACCEPTED
			reply = append(reply, ep.verifier...)
			reply = append(reply, make([]byte, (4-len(ep.verifier)%4)%4)...)
			reply = appendWords(reply, ep.acceptStat(program)...)
		}
		out := append(appendWords(nil, 0x80000000|uint32(len(reply))), reply...)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

func rpcEngine(t *testing.T, ep *rpcEndpoint, opts ...Option) *Engine {
	t.Helper()
	programs, err := ParseRPCPrograms(strings.NewReader(nmapRPCHead))
	require.NoError(t, err)
	opts = append([]Option{WithDialer(ep.dial), WithRPCPrograms(programs), WithWorkers(1)}, opts...)
	return New(buildTestDB(rpcCheckProbe), opts...)
}

func fingerprintRPC(ctx context.Context, engine *Engine, targetPort int) *port.Service {
	target := Target{IP: rpcTargetIP, Port: targetPort, TLSChecked: true}
	return engine.Fingerprint(ctx, []Target{target})[net.JoinHostPort(rpcTargetIP, strconv.Itoa(targetPort))]
}

func TestConfirmedRPCProgramNamesService(t *testing.T) {
	tests := []struct {
		name        string
		port        int
		endpoint    *rpcEndpoint
		wantName    string
		wantVersion string
		wantInfo    string
	}{
		{"NFS on the standard port", nfsPort, &rpcEndpoint{programs: map[uint32][2]uint32{programNFS: {2, 4}}}, "nfs", "2-4", "RPC #100003"},
		{"NFS on a nonstandard port", nonstandardNFSPort, &rpcEndpoint{programs: map[uint32][2]uint32{programNFS: {3, 4}}}, "nfs", "3-4", "RPC #100003"},
		{"NFS replying with a padded verifier", nfsPort, &rpcEndpoint{programs: map[uint32][2]uint32{programNFS: {3, 4}}, verifier: []byte("token")}, "nfs", "3-4", "RPC #100003"},
		{"portmapper", portmapperPort, &rpcEndpoint{programs: map[uint32][2]uint32{programPortmapper: {2, 4}}}, "rpcbind", "2-4", "RPC #100000"},
		{"other program with one version", nonstandardRPCPort, &rpcEndpoint{programs: map[uint32][2]uint32{programMountd: {3, 3}}}, "mountd", "3", "RPC #100005"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Given an RPC endpoint that serves one program.
			engine := rpcEngine(t, tt.endpoint)
			// When the endpoint is fingerprinted.
			got := fingerprintRPC(context.Background(), engine, tt.port)
			// Then the confirmed program names the service, as Nmap reports it.
			require.NotNil(t, got)
			require.Equal(t, tt.wantName, got.Name)
			require.Equal(t, tt.wantVersion, got.Version)
			require.Equal(t, tt.wantInfo, got.ExtraInfo)
		})
	}
}

func TestUnconfirmedRPCOnNFSPortIsNotNFS(t *testing.T) {
	tests := []struct {
		name     string
		endpoint *rpcEndpoint
	}{
		{"program not in nmap-rpc", &rpcEndpoint{programs: map[uint32][2]uint32{programNotInNmapRPC: {1, 1}}}},
		{"every call denied", &rpcEndpoint{deny: true}},
		{"every version accepted", &rpcEndpoint{answer: func(uint32) []uint32 { return []uint32{0} }}}, // SUCCESS
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Given an RPC reply on TCP/2049 that confirms no listed program.
			engine := rpcEngine(t, tt.endpoint)
			// When the endpoint is fingerprinted.
			got := fingerprintRPC(context.Background(), engine, nfsPort)
			// Then it keeps the probe database's generic label, without a program.
			require.NotNil(t, got)
			require.Equal(t, "rpcbind", got.Name)
			require.Empty(t, got.Version)
			require.Empty(t, got.ExtraInfo)
		})
	}
}

func TestRPCServerRejectingEveryProgramIsNotNFS(t *testing.T) {
	// Given a server on TCP/2049 that answers PROG_MISMATCH for any program.
	engine := rpcEngine(t, &rpcEndpoint{answer: func(uint32) []uint32 { return []uint32{2, 2, 4} }})
	// When the endpoint is fingerprinted.
	got := fingerprintRPC(context.Background(), engine, nfsPort)
	// Then the first listed program wins, as in Nmap's rpc-grind, and NFS is not claimed.
	require.NotNil(t, got)
	require.Equal(t, "rpcbind", got.Name)
}

func TestStalledRPCIdentificationEndsAtProbeTimeout(t *testing.T) {
	// Given an NFS endpoint that stops answering before NFS is confirmed.
	const timeout = 200 * time.Millisecond
	ep := &rpcEndpoint{programs: map[uint32][2]uint32{programNFS: {3, 4}}, replies: 1}
	engine := rpcEngine(t, ep, WithTimeout(timeout))
	// When the endpoint is fingerprinted.
	start := time.Now()
	got := fingerprintRPC(context.Background(), engine, nfsPort)
	// Then the probe timeout ends identification and the generic label stays.
	require.Less(t, time.Since(start), 5*timeout)
	require.NotNil(t, got)
	require.Equal(t, "rpcbind", got.Name)
	require.Empty(t, got.ExtraInfo)
}

func TestCancelledRPCIdentificationReturnsPromptly(t *testing.T) {
	// Given an NFS endpoint that stops answering, and a long probe timeout.
	ep := &rpcEndpoint{programs: map[uint32][2]uint32{programNFS: {3, 4}}, replies: 1, stalled: make(chan struct{}, 1)}
	engine := rpcEngine(t, ep, WithTimeout(time.Minute))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-ep.stalled
		cancel()
	}()
	// When fingerprinting is cancelled during identification.
	start := time.Now()
	got := fingerprintRPC(ctx, engine, nfsPort)
	// Then it returns without waiting for the probe timeout or naming NFS.
	require.Less(t, time.Since(start), 5*time.Second)
	require.False(t, got != nil && got.Name == "nfs", "unconfirmed endpoint reported as nfs")
}

func TestOversizedRPCReplyFragmentIsRejected(t *testing.T) {
	// Given a full first fragment followed by one that claims 2 GiB. Only
	// 32-bit builds overflowed here; 64-bit builds rejected it already.
	reply := binary.BigEndian.AppendUint32(nil, rpcMaxReplySize)
	reply = append(reply, make([]byte, rpcMaxReplySize)...)
	reply = binary.BigEndian.AppendUint32(reply, 0xFFFFFFFF)
	// When the record is read.
	got, err := readRPCRecord(bytes.NewReader(reply))
	// Then the size check rejects it before reading the fragment.
	require.ErrorIs(t, err, errNotRPCReply)
	require.Nil(t, got)
}

func TestLocateNmapRPCPrefersFileNextToProbes(t *testing.T) {
	// Given nmap data files in a directory of their own.
	dir := t.TempDir()
	probes := filepath.Join(dir, probeFileName)
	rpc := filepath.Join(dir, rpcFileName)
	require.NoError(t, os.WriteFile(probes, []byte(rpcCheckProbe), 0o600))
	require.NoError(t, os.WriteFile(rpc, []byte(nmapRPCHead), 0o600))
	// When nmap-rpc is located for that probes file.
	got := LocateNmapRPC(probes)
	// Then the file next to it is used.
	require.Equal(t, rpc, got)
}

func TestRealNmapDataNamesNFS(t *testing.T) {
	probesPath := LocateNmapProbes()
	rpcPath := LocateNmapRPC(probesPath)
	if probesPath == "" || rpcPath == "" {
		t.Skip("nmap-service-probes or nmap-rpc not found on system")
	}
	db, err := ParseProbeFile(probesPath)
	require.NoError(t, err)
	programs, err := ParseRPCFile(rpcPath)
	require.NoError(t, err)
	// Given an NFS endpoint and the local Nmap data files.
	ep := &rpcEndpoint{programs: map[uint32][2]uint32{programNFS: {3, 4}}}
	engine := New(db, WithDialer(ep.dial), WithRPCPrograms(programs), WithTimeout(2*time.Second), WithWorkers(1))
	// When the endpoint is fingerprinted.
	got := fingerprintRPC(context.Background(), engine, nfsPort)
	// Then it is reported as NFS.
	require.NotNil(t, got)
	require.Equal(t, "nfs", got.Name)
	require.Equal(t, "3-4", got.Version)
	require.Equal(t, "RPC #100003", got.ExtraInfo)
}
