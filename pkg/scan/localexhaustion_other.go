//go:build !windows

package scan

// isPlatformExhaustion has no extra codes outside Windows, where the errno
// values of syscall are the ones a failed dial returns.
func isPlatformExhaustion(error) bool {
	return false
}

func isPlatformAddrNotAvailable(error) bool {
	return false
}

func isPlatformPermissionDenied(error) bool {
	return false
}

// isPlatformUnreachable has no extra codes outside Windows, where the errno is
// not the Winsock code a dial returns.
func isPlatformUnreachable(error) bool {
	return false
}
