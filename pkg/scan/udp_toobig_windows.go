//go:build windows

package scan

import (
	"errors"
	"syscall"
)

// wsaemsgsize is Winsock's WSAEMSGSIZE. The syscall package does not export it
// on windows, and the value is fixed by the Winsock ABI.
const wsaemsgsize = syscall.Errno(10040)

// isMessageTooLong reports whether a datagram read failed because the reply is
// larger than the buffer. Windows returns WSAEMSGSIZE (and the truncated data);
// the datagram did arrive, so the port answered. Unix truncates silently and
// returns no error, which the read path already treats as an answer.
func isMessageTooLong(err error) bool {
	return errors.Is(err, wsaemsgsize)
}
