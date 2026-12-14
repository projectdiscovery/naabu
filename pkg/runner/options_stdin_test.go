package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadsStdin(t *testing.T) {
	for name, tc := range map[string]struct {
		options  Options
		args     int
		hasStdin bool
		want     bool
	}{
		"piped, no other input": {hasStdin: true, want: true},
		"nothing piped":         {want: false},
		"no-stdin":              {options: Options{DisableStdin: true}, hasStdin: true, want: false},
		"host given":            {options: Options{Host: []string{"127.0.0.1"}}, hasStdin: true, want: false},
		"list given":            {options: Options{HostsFile: "targets.txt"}, hasStdin: true, want: false},
		"positional target":     {args: 1, hasStdin: true, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.options.readsStdin(tc.args, tc.hasStdin))
		})
	}
}
