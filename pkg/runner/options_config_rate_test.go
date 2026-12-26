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
