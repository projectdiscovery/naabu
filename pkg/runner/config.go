package runner

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	goflags "github.com/projectdiscovery/goflags"
	"gopkg.in/yaml.v3"
)

// validateConfigKeys reports keys in a -config file that do not name a flag.
//
// goflags merges the keys it recognises and ignores the rest, so a typo or a
// key from an older version leaves that option at its default while the run
// looks configured. The scan then silently uses a different rate, port list or
// timeout than the file says.
func validateConfigKeys(flagSet *goflags.FlagSet, path string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config file %s: %s", path, err)
	}
	keys := make(map[string]any)
	if err := yaml.Unmarshal(content, &keys); err != nil {
		return fmt.Errorf("read config file %s: %s", path, err)
	}
	if len(keys) == 0 {
		return nil
	}

	known := knownConfigKeys(flagSet)
	var unknown []string
	for key := range keys {
		if _, ok := known[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)

	reported := make([]string, 0, len(unknown))
	for _, key := range unknown {
		if suggestion := nearestConfigKey(key, known); suggestion != "" {
			reported = append(reported, fmt.Sprintf("%s (did you mean %q?)", key, suggestion))
			continue
		}
		reported = append(reported, key)
	}
	return fmt.Errorf("unknown option(s) in config file %s: %s", path, strings.Join(reported, ", "))
}

// configSkippedFlags are registered flags that goflags will not take from a
// config file. They are callbacks (-update/-up) and goflags does not say which
// flags it skips, so they are named here: accepting one would pass this check and
// then be dropped by the merge, which is exactly the silence it exists to end.
var configSkippedFlags = map[string]struct{}{
	"update": {},
	"up":     {},
}

// knownConfigKeys returns every flag name a config file may use. Config keys are
// the long names, which is what the command line accepts too.
func knownConfigKeys(flagSet *goflags.FlagSet) map[string]struct{} {
	known := make(map[string]struct{})
	flagSet.CommandLine.VisitAll(func(f *flag.Flag) {
		if _, skipped := configSkippedFlags[f.Name]; skipped {
			return
		}
		known[f.Name] = struct{}{}
	})
	return known
}

// nearestConfigKey returns the known key closest to key when it is one or two
// edits away, so a typo points at the option that was meant.
func nearestConfigKey(key string, known map[string]struct{}) string {
	best, bestDistance := "", 3
	for candidate := range known {
		d := editDistance(key, candidate)
		if d < bestDistance || (d == bestDistance && candidate < best) {
			best, bestDistance = candidate, d
		}
	}
	return best
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	previous := make([]int, len(b)+1)
	current := make([]int, len(b)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			current[j] = minInt(previous[j]+1, minInt(current[j-1]+1, previous[j-1]+cost))
		}
		previous, current = current, previous
	}
	return previous[len(b)]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
