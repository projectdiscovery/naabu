package runner

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResumeCfg_ConcurrentSaveAndConfigure(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cfg := NewResumeCfg()
	cfg.Retry = 2
	cfg.Seed = 42
	cfg.Index = 100
	require.NoError(t, cfg.SaveResumeConfig())

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = cfg.ConfigureResume()
		}()
		go func() {
			defer wg.Done()
			_ = cfg.SaveResumeConfig()
		}()
	}
	wg.Wait()

	require.Equal(t, 2, cfg.Retry)
	require.Equal(t, int64(42), cfg.Seed)
	require.Equal(t, int64(100), cfg.Index)
}
