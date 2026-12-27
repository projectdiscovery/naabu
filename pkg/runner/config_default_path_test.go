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
func TestResolveConfigFileUsesDefaultPathWhenPresent(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)

	defaultPath := filepath.Join(home, ".config", "naabu", "config.yaml")
	require.Equal(t, "", resolveConfigFile(""), "nothing to read before the file exists")

	require.NoError(t, os.MkdirAll(filepath.Dir(defaultPath), 0o755))
	require.NoError(t, os.WriteFile(defaultPath, []byte("port: \"8005\"\n"), 0o600))

	require.Equal(t, defaultPath, resolveConfigFile(""), "the default path is read once it exists")
}

// -config still wins over the default path, including when the file it names does
// not exist: the user asked for that path and gets the error for it.
func TestResolveConfigFilePrefersTheFlag(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	defaultPath := filepath.Join(home, ".config", "naabu", "config.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(defaultPath), 0o755))
	require.NoError(t, os.WriteFile(defaultPath, []byte("port: \"8005\"\n"), 0o600))

	require.Equal(t, "/tmp/explicit.yaml", resolveConfigFile("/tmp/explicit.yaml"))
}

// A HOME with no config directory leaves the default path unset, so the scan keeps
// its built-in defaults rather than failing on a missing file.
func TestResolveConfigFileWithoutDefaultFile(t *testing.T) {
	setTestHome(t, t.TempDir())
	require.Equal(t, "", resolveConfigFile(""))
}
