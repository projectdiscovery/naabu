//go:build windows

package scan

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isPlatformExhaustion reports the Winsock codes of a local socket shortage.
// Windows returns these from a failed dial, not the invented values that
// syscall.EADDRNOTAVAIL and its siblings hold there.
func isPlatformExhaustion(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL) || errors.Is(err, windows.WSAEMFILE) ||
		errors.Is(err, windows.WSAENOBUFS)
}

func isPlatformAddrNotAvailable(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL)
}

// isPlatformPermissionDenied matches the Winsock code a dial returns when the
// local firewall or policy denies opening a connection.
func isPlatformPermissionDenied(err error) bool {
	return errors.Is(err, windows.WSAEACCES)
}

// isPlatformUnreachable matches the Winsock code a dial returns when this
// machine has no route to the address family.
func isPlatformUnreachable(err error) bool {
	return errors.Is(err, windows.WSAENETUNREACH)
}
