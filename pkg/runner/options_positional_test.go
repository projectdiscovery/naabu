package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPositionalTargets(t *testing.T) {
	targets, err := positionalTargets([]string{"127.0.0.1", "example.com"})
	require.NoError(t, err)
	require.Equal(t, []string{"127.0.0.1", "example.com"}, targets)

	_, err = positionalTargets([]string{"127.0.0.1", "-p", "80"})
	require.ErrorContains(t, err, "-p")
}

func TestParseOptionsPositionalTargetsSplit(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	os.Args = []string{"naabu", "-duc", "-silent", "-host", "1.1.1.1", "-p", "80", "2.2.2.2,EXAMPLE.COM"}
	options := ParseOptions()
	require.Equal(t, []string{"1.1.1.1", "2.2.2.2", "example.com"}, []string(options.Host))
}

func TestParseOptionsPositionalTargetsOverrideConfigHost(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("host: 1.1.1.1\n"), 0o600))

	os.Args = []string{"naabu", "-config", cfg, "-duc", "-silent", "-p", "80", "2.2.2.2"}
	options := ParseOptions()
	require.Equal(t, []string{"2.2.2.2"}, []string(options.Host))
}
