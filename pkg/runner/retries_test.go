package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A negative -retries left the scan loop with zero passes: no probe was ever
// sent and the run reported no ports at all, without any warning. NewRunner
// already normalises an unset (0) value to the default, which is what keeps at
// least one pass in the scan, so a negative value must land there too.
func TestNewRunnerNormalizesNonPositiveRetries(t *testing.T) {
	for _, retries := range []int{0, -1, -7} {
		runner, err := NewRunner(&Options{Retries: retries})
		require.NoError(t, err)
		t.Cleanup(func() { _ = runner.Close() })
		require.Equal(t, DefaultRetriesSynScan, runner.options.Retries, "retries %d must be normalised to the default", retries)
	}
}

// An explicit positive value is the user's choice and must be kept as-is.
func TestNewRunnerKeepsPositiveRetries(t *testing.T) {
	runner, err := NewRunner(&Options{Retries: 2})
	require.NoError(t, err)
	t.Cleanup(func() { _ = runner.Close() })
	require.Equal(t, 2, runner.options.Retries)
}
