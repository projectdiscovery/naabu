package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// setTestHome points the user home at dir for the test. os.UserHomeDir reads HOME
// on unix and USERPROFILE on windows, so both are set: with HOME alone the windows
// job kept the runner's real home, the default path never resolved, and the test
// failed there while passing everywhere else.
func setTestHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// The -config help has always said the default is $HOME/.config/naabu/config.yaml,
// but nothing read that path: a file left there was ignored and the scan ran with
// built-in defaults. These tests pin the documented behaviour.
func TestDefaultConfigFilePathFollowsTheHomeDirectory(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	require.Equal(t, filepath.Join(home, ".config", "naabu", "config.yaml"), DefaultConfigFilePath())
}

// Without a home directory the default would be a path relative to the working
// directory, so a file next to the scan's own files would change the scan without
// anyone asking for it. No home means no default path.
func TestDefaultConfigFilePathWithoutAHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")

	require.Equal(t, "", DefaultConfigFilePath())
}

// -config wins over the default path, including when the file it names does not
// exist: the user asked for that path and gets the error for it.
func TestConfigFileToUsePrefersTheFlag(t *testing.T) {
	path, usedDefault := configFileToUse("/tmp/explicit.yaml", "/home/user/.config/naabu/config.yaml")
	require.Equal(t, "/tmp/explicit.yaml", path)
	require.False(t, usedDefault)
}

// Flag parsing writes a config file at the default path when it is missing, so a
// file found after parsing can be one this run just created. Only a file that was
// there before parsing counts as the default config.
func TestConfigFileToUseNeedsAFileThatExistedBeforeParsing(t *testing.T) {
	path, usedDefault := configFileToUse("", "")
	require.Equal(t, "", path, "a file parsing created is not the user's config file")
	require.False(t, usedDefault)

	defaultPath := filepath.Join(t.TempDir(), "config.yaml")
	path, usedDefault = configFileToUse("", defaultPath)
	require.Equal(t, defaultPath, path, "a file that was already there is read")
	require.True(t, usedDefault, "and the run says which file it read")
}

// The default path is read when a file is there, and the run says so: the file is
// named after output is configured, so -silent can suppress the line.
func TestDefaultConfigIsReadWhenTheFileIsThere(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	defaultPath := filepath.Join(home, ".config", "naabu", "config.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(defaultPath), 0o755))
	require.NoError(t, os.WriteFile(defaultPath, []byte("port: \"8005\"\n"), 0o600))

	path, usedDefault := configFileToUse("", DefaultConfigFilePath())
	require.Equal(t, defaultPath, path)
	require.True(t, usedDefault)
}
