package fingerprint

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	probeFileName = "nmap-service-probes"
	rpcFileName   = "nmap-rpc"
)

// LocateNmapProbes searches common nmap installation paths for the service probes file.
// Returns the path to the file, or empty string if not found.
func LocateNmapProbes() string {
	return locateNmapFile(probeFileName)
}

// LocateNmapRPC returns the nmap-rpc file next to probeFile, where nmap
// installs it, or else from common nmap installation paths.
// Returns an empty string if not found.
func LocateNmapRPC(probeFile string) string {
	if probeFile != "" {
		if path := filepath.Join(filepath.Dir(probeFile), rpcFileName); fileExists(path) {
			return path
		}
	}
	return locateNmapFile(rpcFileName)
}

func locateNmapFile(name string) string {
	candidates := nmapDataPaths(name)
	for _, p := range candidates {
		if fileExists(p) {
			return p
		}
	}

	// last resort: ask nmap itself via --datadir or locate the binary
	if nmapPath, err := exec.LookPath("nmap"); err == nil {
		dir := filepath.Dir(nmapPath)
		// nmap binary is typically in bin/, data files in share/nmap/
		shareDir := filepath.Join(filepath.Dir(dir), "share", "nmap", name)
		if fileExists(shareDir) {
			return shareDir
		}
		// some installs put data next to the binary
		nextTo := filepath.Join(dir, name)
		if fileExists(nextTo) {
			return nextTo
		}
	}

	return ""
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func nmapDataPaths(name string) []string {
	var paths []string

	switch runtime.GOOS {
	case "darwin":
		paths = append(paths,
			"/opt/homebrew/share/nmap/"+name,
			"/usr/local/share/nmap/"+name,
			"/opt/local/share/nmap/"+name,
		)
	case "linux":
		paths = append(paths,
			"/usr/share/nmap/"+name,
			"/usr/local/share/nmap/"+name,
			"/snap/nmap/current/usr/share/nmap/"+name,
		)
	case "windows":
		programFiles := os.Getenv("ProgramFiles")
		if programFiles == "" {
			programFiles = `C:\Program Files`
		}
		programFilesX86 := os.Getenv("ProgramFiles(x86)")
		if programFilesX86 == "" {
			programFilesX86 = `C:\Program Files (x86)`
		}
		paths = append(paths,
			filepath.Join(programFiles, "Nmap", name),
			filepath.Join(programFilesX86, "Nmap", name),
		)
	}

	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, ".nmap", name))
	}

	if nmapDir := os.Getenv("NMAPDIR"); nmapDir != "" {
		paths = append([]string{filepath.Join(nmapDir, name)}, paths...)
	}

	// XDG data dirs on Linux
	if xdg := os.Getenv("XDG_DATA_DIRS"); xdg != "" {
		for _, dir := range strings.Split(xdg, ":") {
			paths = append(paths, filepath.Join(dir, "nmap", name))
		}
	}

	return paths
}
