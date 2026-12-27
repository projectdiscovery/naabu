package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The config file is a documented way to set the scan knobs, and the timing
// template must not overwrite a value it supplied: a config that lowers -rate
// for a fragile target was silently replaced by the template's default.
func TestParseOptionsConfigRateSurvivesTimingTemplate(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("rate: 5\nretries: 1\n"), 0o600))

	os.Args = []string{"naabu", "-config", cfg, "-duc", "-silent", "-host", "1.1.1.1", "-p", "80"}
	options := ParseOptions()

	require.Equal(t, 5, options.Rate, "the rate from the config file was overwritten")
	require.Equal(t, 1, options.Retries, "the retries from the config file were overwritten")
}

// The fix must not stop the template from filling knobs nobody set.
func TestParseOptionsTimingTemplateStillApplies(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("port: 80\n"), 0o600))

	t.Run("template fills an untouched knob", func(t *testing.T) {
		os.Args = []string{"naabu", "-config", cfg, "-duc", "-silent", "-host", "1.1.1.1", "-T", "5"}
		options := ParseOptions()
		require.Equal(t, 30000, options.Rate)
		require.Equal(t, 1, options.Retries)
	})

	t.Run("command line still wins over the template", func(t *testing.T) {
		os.Args = []string{"naabu", "-config", cfg, "-duc", "-silent", "-host", "1.1.1.1", "-T", "5", "-rate", "100", "-retries", "2"}
		options := ParseOptions()
		require.Equal(t, 100, options.Rate)
		require.Equal(t, 2, options.Retries)
	})
}

// The same blind spot hit the other "was it set" checks: a config seed was
// ignored by the shard seed, and a config metrics port left the endpoint off.
func TestParseOptionsConfigSeedAndMetricsPort(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("seed: 42\nmetrics-port: 9000\n"), 0o600))

	os.Args = []string{"naabu", "-config", cfg, "-duc", "-silent", "-host", "1.1.1.1", "-p", "80"}
	options := ParseOptions()

	require.True(t, options.SeedSet, "a seed from the config file was ignored")
	require.Equal(t, int64(42), options.Seed)
	require.True(t, options.EnableProgressBar, "a metrics port from the config file left the endpoint off")
}

// A key set to its registered default is still supplied by the config file, so
// the template must not replace it with the preset's value.
func TestParseOptionsConfigDefaultValuedKeyIsHonoured(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	// retries: 3 is the compile-time default; -T 5 would otherwise set 1.
	require.NoError(t, os.WriteFile(cfg, []byte("retries: 3\n"), 0o600))

	os.Args = []string{"naabu", "-config", cfg, "-duc", "-silent", "-host", "1.1.1.1", "-p", "80", "-T", "5"}
	options := ParseOptions()

	require.Equal(t, 3, options.Retries, "a default-valued config key was overwritten by the template")
}

// Passive mode turns stream on during validation, after the metrics decision
// runs, so the metrics port has to be ignored here rather than enable stats the
// stream path then rejects.
func TestEnableMetricsIgnoresPassiveMode(t *testing.T) {
	for _, options := range []*Options{
		{Passive: true},
		{PassiveSources: []string{"shodan-idb"}},
		{Stream: true},
	} {
		options.enableMetricsIfPortSet(map[string]struct{}{"metrics-port": {}})
		require.False(t, options.EnableProgressBar, "metrics were enabled for a stream-backed mode")
	}
}

// flagSet.Parse merges the default config file without -config, so its keys
// must reach the template, seed and metrics checks as well.
func TestParseOptionsDefaultConfigFileKeysAreHonoured(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	configDir, err := os.UserConfigDir()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(configDir, "naabu"), 0o755))
	cfg := filepath.Join(configDir, "naabu", "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("rate: 5\nretries: 1\nseed: 42\nmetrics-port: 9000\n"), 0o600))

	os.Args = []string{"naabu", "-duc", "-silent", "-host", "1.1.1.1", "-p", "80"}
	options := ParseOptions()

	require.Equal(t, 5, options.Rate, "the rate from the default config file was overwritten")
	require.Equal(t, 1, options.Retries, "the retries from the default config file were overwritten")
	require.True(t, options.SeedSet, "a seed from the default config file was ignored")
	require.True(t, options.EnableProgressBar, "a metrics port from the default config file left the endpoint off")
}

// The generated default config is made of commented-out keys, which must not
// count as supplied.
func TestConfigFileKeysSkipsCommentsAndNestedLines(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	data := "# rate: 5\n\nretries: 1\r\n  nested: x\n- item\nseed: 42 # trailing\n"
	require.NoError(t, os.WriteFile(cfg, []byte(data), 0o600))
	require.Equal(t, []string{"retries", "seed"}, configFileKeys(cfg))
}
