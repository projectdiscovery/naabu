package runner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/stretchr/testify/require"
)

// A -o file that cannot be created used to be logged and forgotten: the run
// kept scanning, printed what it found, and exited 0, so a pipeline that asked
// for a file and checked the status read a lost result as a clean run. The
// failure is kept on the runner and reported at the end.
func TestWriteOutputReportsAFileItCouldNotCreate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a directory's mode does not stop a write on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("a directory the owner cannot write to does not stop root")
	}
	readOnly := t.TempDir()
	require.NoError(t, os.Chmod(readOnly, 0o555))
	t.Cleanup(func() { _ = os.Chmod(readOnly, 0o755) })

	r := &Runner{options: &Options{Output: filepath.Join(readOnly, "out.txt")}}
	found := result.NewResult()
	found.AddPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})

	r.writeOutput(found, nil)

	require.Error(t, r.OutputError(), "the run has to report the file it could not create")
	require.NoFileExists(t, r.options.Output)
}

// A file that is written is not a failure, and the run reports nothing.
func TestWriteOutputReportsNothingForAFileItWrote(t *testing.T) {
	r := &Runner{options: &Options{Output: filepath.Join(t.TempDir(), "out.txt")}}
	found := result.NewResult()
	found.AddPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})

	r.writeOutput(found, nil)

	require.NoError(t, r.OutputError(), "a file that was written is not a failure")
	require.FileExists(t, r.options.Output)
}

// The nmap writers (-oX, -oG, and both under -oA) report a file they could not
// create the same way -o does, so the run does not exit 0 without them.
func TestWriteNmapFormatsReportsAFileItCouldNotCreate(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(o *Options, path string)
	}{
		{"xml", func(o *Options, path string) { o.XMLOutput = path }},
		{"greppable", func(o *Options, path string) { o.GrepOutput = path }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := newConnectRunner(t)
			// A directory where the file should go cannot be opened as a file.
			path := t.TempDir()
			tc.set(runner.options, path)
			found := result.NewResult()
			found.AddPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})

			runner.writeNmapFormats(found)

			require.ErrorContains(t, runner.OutputError(), path)
		})
	}
}

func TestWriteNmapFormatsReportsNothingForFilesItWrote(t *testing.T) {
	runner := newConnectRunner(t)
	dir := t.TempDir()
	runner.options.XMLOutput = filepath.Join(dir, "out.xml")
	runner.options.GrepOutput = filepath.Join(dir, "out.gnmap")
	found := result.NewResult()
	found.AddPort("192.0.2.1", &port.Port{Port: 80, Protocol: protocol.TCP})

	runner.writeNmapFormats(found)

	require.NoError(t, runner.OutputError())
	require.FileExists(t, runner.options.XMLOutput)
	require.FileExists(t, runner.options.GrepOutput)
}
