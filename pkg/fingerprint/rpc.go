package fingerprint

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
)

// rpcServiceName is the name nmap-service-probes gives every ONC RPC reply,
// whichever program sent it.
const rpcServiceName = "rpcbind"

// ONC RPC message fields (RFC 5531) used to identify the program.
const (
	rpcLastFragment = 1 << 31
	rpcCall         = 0
	rpcReply        = 1
	rpcVersion      = 2
	rpcMsgAccepted  = 0
	rpcProgMismatch = 2
	// rpcUnsupportedVersion is the program version Nmap's RPCCheck probe
	// sends. A served program rejects it with PROG_MISMATCH and its version
	// range; any other program answers PROG_UNAVAIL.
	rpcUnsupportedVersion = 0x0001977C
	// A reply to a NULL call is a few words plus a verifier of at most 400 bytes.
	rpcMaxReplySize = 1024
)

var errNotRPCReply = errors.New("not an ONC RPC reply")

// RPCProgram is an ONC RPC program listed in Nmap's nmap-rpc file.
type RPCProgram struct {
	Name   string
	Number uint32
}

// ParseRPCFile reads and parses an nmap-rpc file.
func ParseRPCFile(path string) ([]RPCProgram, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening rpc file: %w", err)
	}
	defer f.Close() //nolint:errcheck
	return ParseRPCPrograms(f)
}

// ParseRPCPrograms reads nmap-rpc lines ("name number [aliases] [# comment]")
// in file order. Lines without a program number are skipped.
func ParseRPCPrograms(r io.Reader) ([]RPCProgram, error) {
	var programs []RPCProgram
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		number, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		programs = append(programs, RPCProgram{Name: fields[0], Number: uint32(number)})
	}
	return programs, scanner.Err()
}

// identifyRPCProgram names the ONC RPC program behind r, which the probe
// database labels rpcServiceName for any RPC reply. Like Nmap's rpc-grind
// script, it sends NULL calls with an unsupported version on one connection
// until a program answers PROG_MISMATCH. r is left unchanged when no program
// is confirmed before the probe timeout or cancellation.
func (e *Engine) identifyRPCProgram(ctx context.Context, t Target, r *Result) {
	conn, release, err := e.connect(ctx, t, net.JoinHostPort(t.IP, strconv.Itoa(t.Port)), r.TLS)
	if err != nil {
		return
	}
	defer release()

	for i, program := range e.rpcPrograms {
		low, high, served, err := rpcNullCall(conn, uint32(i)+1, program.Number)
		if err != nil {
			return
		}
		if served {
			r.Name = program.Name
			r.Version = rpcVersionRange(low, high)
			r.ExtraInfo = "RPC #" + strconv.FormatUint(uint64(program.Number), 10)
			return
		}
	}
}

// rpcNullCall sends a NULL call with an unsupported version to program and
// reports the version range when the reply confirms that program is served.
func rpcNullCall(conn io.ReadWriter, xid, program uint32) (low, high uint32, served bool, err error) {
	call := binary.BigEndian.AppendUint32(nil, rpcLastFragment|40)
	for _, word := range []uint32{
		xid, rpcCall, rpcVersion, program, rpcUnsupportedVersion,
		0,    // NULL procedure
		0, 0, // AUTH_NONE credential
		0, 0, // AUTH_NONE verifier
	} {
		call = binary.BigEndian.AppendUint32(call, word)
	}
	if _, err := conn.Write(call); err != nil {
		return 0, 0, false, err
	}
	reply, err := readRPCRecord(conn)
	if err != nil {
		return 0, 0, false, err
	}
	return parseRPCReply(reply, xid)
}

// readRPCRecord reads one record-marked RPC message (RFC 5531, section 11).
func readRPCRecord(r io.Reader) ([]byte, error) {
	var record []byte
	for {
		var mark [4]byte
		if _, err := io.ReadFull(r, mark[:]); err != nil {
			return nil, err
		}
		header := binary.BigEndian.Uint32(mark[:])
		size := int(header &^ rpcLastFragment)
		// Compare with the room left: len(record)+size overflows a 32-bit int.
		if size > rpcMaxReplySize-len(record) {
			return nil, errNotRPCReply
		}
		record = append(record, make([]byte, size)...)
		if _, err := io.ReadFull(r, record[len(record)-size:]); err != nil {
			return nil, err
		}
		if header&rpcLastFragment != 0 {
			return record, nil
		}
	}
}

// parseRPCReply returns the version range of a PROG_MISMATCH reply to xid.
// Other accepted replies and MSG_DENIED leave the program unconfirmed.
func parseRPCReply(reply []byte, xid uint32) (low, high uint32, served bool, err error) {
	word := binary.BigEndian.Uint32
	if len(reply) < 12 || word(reply) != xid || word(reply[4:]) != rpcReply {
		return 0, 0, false, errNotRPCReply
	}
	if word(reply[8:]) != rpcMsgAccepted {
		return 0, 0, false, nil
	}
	body := reply[12:]
	if len(body) < 8 {
		return 0, 0, false, errNotRPCReply
	}
	verifierSize := (uint64(word(body[4:])) + 3) &^ 3
	body = body[8:]
	if uint64(len(body)) < verifierSize+4 {
		return 0, 0, false, errNotRPCReply
	}
	body = body[verifierSize:]
	if word(body) != rpcProgMismatch {
		return 0, 0, false, nil
	}
	if len(body) < 12 {
		return 0, 0, false, errNotRPCReply
	}
	return word(body[4:]), word(body[8:]), true, nil
}

// rpcVersionRange formats versions as Nmap does: "2-4", or "3" for one version.
func rpcVersionRange(low, high uint32) string {
	if low == high {
		return strconv.FormatUint(uint64(low), 10)
	}
	return fmt.Sprintf("%d-%d", low, high)
}
