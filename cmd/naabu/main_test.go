package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/runner"
	"github.com/stretchr/testify/require"
)

type fakeRunner struct {
	outputErr error
	closed    bool
}

func (f *fakeRunner) OutputError() error { return f.outputErr }
func (f *fakeRunner) Close() error       { f.closed = true; return nil }

func writeResumeFile(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", t.TempDir())
	} else {
		t.Setenv("HOME", t.TempDir())
	}
	path := runner.DefaultResumeFilePath()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
	return path
}

// An output file that could not be created makes the run exit 1, but only after
// the runner is closed (OnClose flushes a dashboard upload) and the resume file
// of the finished scan is removed.
func TestFinishRunClosesTheRunnerWhenAnOutputFileFailed(t *testing.T) {
	resumeFile := writeResumeFile(t)
	r := &fakeRunner{outputErr: errors.New("could not create output file /nope/out.txt")}

	code := finishRun(r, &runner.Options{ResumeCfg: runner.NewResumeCfg()})

	require.Equal(t, 1, code)
	require.True(t, r.closed, "the runner has to be closed before the run exits")
	require.NoFileExists(t, resumeFile)
}

func TestFinishRunExitsZeroWhenEveryOutputWasWritten(t *testing.T) {
	resumeFile := writeResumeFile(t)
	r := &fakeRunner{}

	code := finishRun(r, &runner.Options{ResumeCfg: runner.NewResumeCfg()})

	require.Equal(t, 0, code)
	require.True(t, r.closed)
	require.NoFileExists(t, resumeFile)
}
