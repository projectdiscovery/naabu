package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	fileutil "github.com/projectdiscovery/utils/file"
	permissionutil "github.com/projectdiscovery/utils/permission"
)

// Default resume file
const defaultResumeFileName = "resume.cfg"

// DefaultResumeFolderPath returns the default resume folder path
func DefaultResumeFolderPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return defaultResumeFileName
	}
	return filepath.Join(home, ".config", "naabu")
}

// DefaultResumeFilePath returns the default resume file full path
func DefaultResumeFilePath() string {
	return filepath.Join(DefaultResumeFolderPath(), defaultResumeFileName)
}

// ResumeCfg contains the scan progression
type ResumeCfg struct {
	sync.RWMutex
	Retry int   `json:"retry"`
	Seed  int64 `json:"seed"`
	Index int64 `json:"index"`
	// resumed records that this run loaded a checkpoint, so it probes only part
	// of the (host, port) space and cannot tell a silent host from an unprobed
	// one. See enableFilteredCount.
	resumed bool
}

// NewResumeCfg creates a new scan progression structure
func NewResumeCfg() *ResumeCfg {
	return &ResumeCfg{}
}

// SaveResumeConfig to file
func (resumeCfg *ResumeCfg) SaveResumeConfig() error {
	resumeCfg.RLock()
	defer resumeCfg.RUnlock()

	data, err := json.MarshalIndent(resumeCfg, "", "\t")
	if err != nil {
		return err
	}
	resumeFolderPath := DefaultResumeFolderPath()
	if !fileutil.FolderExists(resumeFolderPath) {
		if err := fileutil.CreateFolder(resumeFolderPath); err != nil {
			return err
		}
	}

	return os.WriteFile(DefaultResumeFilePath(), data, permissionutil.ConfigFilePermission)
}

// ConfigureResume read the resume config file
func (resumeCfg *ResumeCfg) ConfigureResume() error {
	gologger.Info().Msg("Resuming from save checkpoint")
	return resumeCfg.configureResumeFrom(DefaultResumeFilePath())
}

// configureResumeFrom loads a checkpoint at path. The path is part of every
// error: a checkpoint that cannot be parsed used to fail with the decoder's own
// message and nothing else, so a run that resumed from a truncated file said
// "invalid character 'o' in literal null" and named no file.
func (resumeCfg *ResumeCfg) configureResumeFrom(path string) error {
	resumeCfg.Lock()
	defer resumeCfg.Unlock()

	file, err := os.ReadFile(path)
	if err != nil {
		return errors.Wrapf(err, "could not read resume checkpoint %s", path)
	}
	if err := json.Unmarshal(file, resumeCfg); err != nil {
		return errors.Wrapf(err, "could not parse resume checkpoint %s", path)
	}
	resumeCfg.resumed = true
	return nil
}

// ShouldSaveResume file
func (resumeCfg *ResumeCfg) ShouldSaveResume() bool {
	return true
}

// CleanupResumeConfig cleaning up the config file
func (resumeCfg *ResumeCfg) CleanupResumeConfig() {
	if fileutil.FileExists(DefaultResumeFilePath()) {
		_ = os.Remove(DefaultResumeFilePath())
	}
}
