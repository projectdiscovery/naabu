//go:build !windows

package scan

// isMessageTooLong is the Windows-only read error for a reply larger than the
// buffer. On unix a short read truncates the datagram and reports no error, so
// the successful-read path already counts it as an answer.
func isMessageTooLong(error) bool {
	return false
}
