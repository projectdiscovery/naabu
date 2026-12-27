package runner

import (
	"testing"

	"github.com/projectdiscovery/clistats"
	goflags "github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"
)

func TestEnableMetricsIfPortSet(t *testing.T) {
	for name, tc := range map[string]struct {
		port int
		set  map[string]struct{}
		want bool
	}{
		// The flag's default port is what an Options built from flags carries.
		"default port":  {port: 63636, set: map[string]struct{}{}, want: false},
		"long flag":     {port: 63636, set: map[string]struct{}{"metrics-port": {}}, want: true},
		"short flag":    {port: 63636, set: map[string]struct{}{"mp": {}}, want: true},
		"explicit zero": {port: 0, set: map[string]struct{}{"mp": {}}, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			options := &Options{MetricsPort: tc.port}
			options.enableMetricsIfPortSet(tc.set)
			require.Equal(t, tc.want, options.EnableProgressBar)
		})
	}
}

func TestMetricsPortIgnoredInStreamMode(t *testing.T) {
	options := &Options{Stream: true}
	options.enableMetricsIfPortSet(map[string]struct{}{"mp": {}})
	require.False(t, options.EnableProgressBar)
}

func TestStatsRejectedInStreamMode(t *testing.T) {
	options := validBaseOptions()
	options.Stream = true
	options.EnableProgressBar = true
	require.ErrorContains(t, options.ValidateOptions(), "stats not supported in stream active mode")
}

func validBaseOptions() *Options {
	return &Options{
		Host:  goflags.StringSlice{"127.0.0.1"},
		Ports: "80",
		Rate:  1000,
	}
}

// -stats with -mp 0 asks for console statistics and no endpoint. Left alone the
// stats engine would open /metrics on a random free port instead.
func TestStatsWithZeroMetricsPortKeepsTheEndpointOff(t *testing.T) {
	before := clistats.DefaultOptions
	defer func() { clistats.DefaultOptions = before }()

	r, err := NewRunner(&Options{
		Host:              []string{"127.0.0.1"},
		Ports:             "80",
		Rate:              1000,
		EnableProgressBar: true,
		MetricsPort:       0,
	})
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	require.NotNil(t, r.stats, "-stats still gives console statistics")
	require.False(t, r.stats.Options.Web, "no endpoint was asked for")
	require.True(t, clistats.DefaultOptions.Web, "the package defaults must not be edited")
}
