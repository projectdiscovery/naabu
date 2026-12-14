package runner

import (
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
