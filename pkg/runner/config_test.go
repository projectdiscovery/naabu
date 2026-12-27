package runner

import (
	"os"
	"path/filepath"
	"testing"

	goflags "github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"
)

func configTestFlagSet(t *testing.T) *goflags.FlagSet {
	t.Helper()
	flagSet := goflags.NewFlagSet()
	var ports, rate string
	flagSet.StringVarP(&ports, "p", "port", "", "ports to scan")
	flagSet.StringVar(&rate, "rate", "", "packets per second")
	return flagSet
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// goflags drops keys it does not know, so a typo in a config file used to leave
// the option at its default and scan with settings nobody asked for.
func TestConfigUnknownKeyIsRefused(t *testing.T) {
	path := writeConfig(t, "port: \"8005\"\nratee: 5\n")

	err := validateConfigKeys(configTestFlagSet(t), path)
	require.ErrorContains(t, err, "unknown option(s) in config file")
	require.ErrorContains(t, err, "ratee")
}

func TestConfigUnknownKeySuggestsTheRealOne(t *testing.T) {
	path := writeConfig(t, "ratee: 5\n")

	err := validateConfigKeys(configTestFlagSet(t), path)
	require.ErrorContains(t, err, `ratee (did you mean "rate"?)`)
}

func TestConfigKnownKeysPass(t *testing.T) {
	path := writeConfig(t, "port: \"8005\"\nrate: 100\n")

	require.NoError(t, validateConfigKeys(configTestFlagSet(t), path))
}

// A key that names no flag and is not close to one is reported as it is, with no
// misleading suggestion.
func TestConfigUnknownKeyWithoutSuggestion(t *testing.T) {
	path := writeConfig(t, "totally-different-option: 1\n")

	err := validateConfigKeys(configTestFlagSet(t), path)
	require.ErrorContains(t, err, "totally-different-option")
	require.NotContains(t, err.Error(), "did you mean")
}

func TestConfigEmptyFilePasses(t *testing.T) {
	require.NoError(t, validateConfigKeys(configTestFlagSet(t), writeConfig(t, "")))
}

func TestEditDistance(t *testing.T) {
	require.Equal(t, 0, editDistance("rate", "rate"))
	require.Equal(t, 1, editDistance("ratee", "rate"))
	require.Equal(t, 1, editDistance("rate", "ratx"))
	require.Equal(t, 2, editDistance("rate", "rt"))
	require.Equal(t, 3, editDistance("abc", "xyz"))
}
