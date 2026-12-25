//go:build darwin

package privileges

import (
	"fmt"
	"os"
)

// isPrivileged reports whether the current process can perform raw/pcap scan
// operations: either running as root, or holding read/write access to a BPF
// device (/dev/bpf*), which is how Wireshark's ChmodBPF / access_bpf grants
// capture and injection permission to non-root users.
func isPrivileged() bool {
	if os.Geteuid() == 0 {
		return true
	}
	return hasBPFAccess()
}

// hasBPFAccess probes /dev/bpf0..N for read/write access. Opening and closing
// immediately avoids consuming a device; any accessible node is sufficient
// because the pcap handles are opened later by the scan path.
func hasBPFAccess() bool {
	for i := 0; i < 16; i++ {
		f, err := os.OpenFile(fmt.Sprintf("/dev/bpf%d", i), os.O_RDWR, 0)
		if err == nil {
			_ = f.Close()
			return true
		}
	}
	return false
}
