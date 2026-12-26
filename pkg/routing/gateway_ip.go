package routing

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	gatewayMacMu sync.RWMutex
	GatewayMac   = make(map[string]net.HardwareAddr)
)

func GetGatewayMac(gateway string) (net.HardwareAddr, error) {
	if gateway == "" {
		return nil, errors.New("gateway mac not found")
	}
	gatewayMacMu.RLock()
	if IP, ok := GatewayMac[gateway]; ok {
		gatewayMacMu.RUnlock()
		return IP, nil
	}
	gatewayMacMu.RUnlock()

	mac, err := lookupGatewayMac(gateway)
	if err != nil && runtime.GOOS == "darwin" {
		// macOS non-root pcap injection needs the next-hop MAC before it can
		// emit an Ethernet frame, but the ARP cache is often empty for on-link
		// targets. Trigger the kernel's own ARP resolution with a tiny UDP
		// datagram, then re-read the cache.
		if resolved, rerr := resolveARPMacDarwin(gateway); rerr == nil {
			mac, err = resolved, nil
		}
	}
	if err != nil {
		return nil, err
	}

	gatewayMacMu.Lock()
	GatewayMac[gateway] = mac
	gatewayMacMu.Unlock()
	return mac, nil
}

// lookupGatewayMac queries the OS ARP cache for gateway.
func lookupGatewayMac(gateway string) (net.HardwareAddr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		// Windows arp has no -n; -a dumps the table (optionally filtered by IP).
		cmd = exec.CommandContext(ctx, "arp", "-a", gateway)
	} else {
		cmd = exec.CommandContext(ctx, "arp", "-n", gateway)
	}
	output, err := cmd.CombinedOutput()
	if err != nil && runtime.GOOS != "windows" {
		return nil, err
	}

	mac, parseErr := parseARPHardwareAddr(gateway, string(output))
	if parseErr != nil {
		// Some Windows builds ignore the IP filter; fall back to the full table.
		if runtime.GOOS == "windows" {
			fbCtx, fbCancel := context.WithTimeout(context.Background(), 3*time.Second)
			cmd = exec.CommandContext(fbCtx, "arp", "-a")
			fullOut, fullErr := cmd.CombinedOutput()
			fbCancel()
			if fullErr == nil {
				mac, parseErr = parseARPHardwareAddr(gateway, string(fullOut))
			}
		}
		if parseErr != nil {
			if err != nil {
				return nil, err
			}
			return nil, parseErr
		}
	}
	return mac, nil
}

// resolveARPMacDarwin triggers the kernel to resolve target's link-layer
// address by sending a tiny UDP datagram (the kernel emits its own ARP request
// for on-link targets as a side effect), then polls the ARP cache briefly for
// the resolved entry. This is needed by the non-root macOS pcap inject path,
// which must address Ethernet frames to the next hop without a raw socket.
func resolveARPMacDarwin(target string) (net.HardwareAddr, error) {
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(target, "9"), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if mac, err := lookupGatewayMac(target); err == nil {
			return mac, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("gateway mac not found")
	}
	return nil, lastErr
}

// parseMachardwareAddr parses a MAC from arp output. macOS `arp -n` prints
// hex octets without a leading zero (e.g. "1c:98:ec:f:90:ed"), which
// net.ParseMAC rejects; zero-pad those octets before retrying.
func parseMachardwareAddr(s string) (net.HardwareAddr, error) {
	if mac, err := net.ParseMAC(s); err == nil {
		return mac, nil
	}
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return nil, errors.New("invalid MAC address")
	}
	for i, part := range parts {
		if len(part) == 1 {
			parts[i] = "0" + part
		} else if len(part) != 2 {
			return nil, errors.New("invalid MAC address")
		}
	}
	return net.ParseMAC(strings.Join(parts, ":"))
}

// parseARPHardwareAddr extracts the MAC for ip from arp command output.
// Supports Linux `arp -n`, macOS `arp -n`, and Windows `arp -a` formats.
func parseARPHardwareAddr(ip, output string) (net.HardwareAddr, error) {
	target := net.ParseIP(ip)
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if target != nil {
			// Match the IP as a whole field so 192.168.1.1 does not hit 192.168.1.10.
			hasIP := false
			for _, f := range fields {
				f = strings.Trim(f, "[](),")
				if f == ip {
					hasIP = true
					break
				}
				if parsed := net.ParseIP(f); parsed != nil && parsed.Equal(target) {
					hasIP = true
					break
				}
			}
			if !hasIP {
				continue
			}
		}
		for _, part := range fields {
			part = strings.Trim(part, "[](),")
			mc, err := parseMachardwareAddr(part)
			if err != nil {
				continue
			}
			return mc, nil
		}
	}
	return nil, errors.New("gateway mac not found")
}
