package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A checkpoint that cannot be parsed used to fail with the decoder's own message
// and nothing else, so a run that resumed from a truncated file said
// "invalid character 'o' in literal null (expecting 'u')" and named no file.
func TestResumeCheckpointErrorNamesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte("not json at all{{{"), 0o600))

	err := NewResumeCfg().configureResumeFrom(path)

	require.Error(t, err)
	require.Contains(t, err.Error(), path, "the failure has to name the checkpoint it read")
	require.Contains(t, err.Error(), "could not parse resume checkpoint")
}

// A checkpoint that is not there names the file too, instead of only the system
// error.
func TestResumeCheckpointMissingFileNamesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")

	err := NewResumeCfg().configureResumeFrom(path)

	require.Error(t, err)
	require.Contains(t, err.Error(), path)
}

// A checkpoint that parses is loaded and marks the run as resumed.
func TestResumeCheckpointLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"retry":1,"seed":42,"index":7}`), 0o600))

	cfg := NewResumeCfg()
	require.NoError(t, cfg.configureResumeFrom(path))
	require.Equal(t, 1, cfg.Retry)
	require.Equal(t, int64(42), cfg.Seed)
	require.Equal(t, int64(7), cfg.Index)
	require.True(t, cfg.resumed)
}
