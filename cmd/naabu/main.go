package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/logrusorgru/aurora"
	_ "github.com/projectdiscovery/fdmax/autofdmax"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/internal/pdcp"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
)

func main() {
	// Parse the command line flags and read config files
	options := runner.ParseOptions()

	// validation for local results file upload
	if options.AssetFileUpload != "" {
		if setupOptionalAssetUpload(options) == nil {
			gologger.Fatal().Msgf("Could not set up dashboard upload\n")
		}
		file, err := os.Open(options.AssetFileUpload)
		if err != nil {
			gologger.Fatal().Msgf("Could not open file: %s\n", err)
		}
		defer func() {
			if err := file.Close(); err != nil {
				gologger.Error().Msgf("Could not close file: %s\n", err)
			}
		}()
		dec := json.NewDecoder(file)
		for dec.More() {
			var r runner.Result
			err := dec.Decode(&r)
			if err != nil {
				gologger.Fatal().Msgf("Could not decode jsonl file: %s\n", err)
			}
			service := &port.Service{
				DeviceType:  r.DeviceType,
				ExtraInfo:   r.ExtraInfo,
				HighVersion: r.HighVersion,
				Hostname:    r.Hostname,
				LowVersion:  r.LowVersion,
				Method:      r.Method,
				Name:        r.Name,
				OSType:      r.OSType,
				Product:     r.Product,
				Proto:       r.Proto,
				RPCNum:      r.RPCNum,
				Banner:      r.Banner,
				ServiceFP:   r.ServiceFP,
				Tunnel:      r.Tunnel,
				Version:     r.Version,
				Confidence:  r.Confidence,
			}
			var osfp *result.OSFingerprint
			if r.OS != "" || r.OSCPE != "" {
				osfp = &result.OSFingerprint{Target: r.IP, OSDetails: r.OS, OSCPE: r.OSCPE}
			}
			options.OnResult(&result.HostResult{
				Host: r.Host,
				IP:   r.IP,
				Ports: []*port.Port{
					{
						Port:     r.Port,
						Protocol: protocol.ParseProtocol(r.Protocol),
						TLS:      r.TLS,
						Service:  service,
					},
				},
				OS: osfp,
			})
		}
		options.OnClose()
		return
	}

	// setup optional asset upload
	_ = setupOptionalAssetUpload(options)

	naabuRunner, err := runner.NewRunner(options)
	if err != nil {
		gologger.Fatal().Msgf("Could not create runner: %s\n", err)
	}

	// Setup context with cancelation
	ctx, cancel := context.WithCancel(context.Background())

	// Setup signal handling
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-c
		gologger.Info().Msgf("Received signal: %s, exiting gracefully...\n", sig)

		// Cancel context to stop ongoing tasks
		cancel()

		// Try to save resume config if needed
		if options.ResumeCfg != nil && options.ResumeCfg.ShouldSaveResume() {
			gologger.Info().Msgf("Creating resume file: %s\n", runner.DefaultResumeFilePath())
			if err := options.ResumeCfg.SaveResumeConfig(); err != nil {
				gologger.Error().Msgf("Couldn't create resume file: %s\n", err)
			}
		}

		// Show scan result if runner is available
		if naabuRunner != nil {
			naabuRunner.ShowScanResultOnExit()

			if err := naabuRunner.Close(); err != nil {
				gologger.Error().Msgf("Couldn't close runner: %s\n", err)
			}
		}

		// Final flush if gologger has a Close method (placeholder if exists)
		// Example: gologger.Close()

		os.Exit(1)
	}()

	// Start enumeration
	if err := naabuRunner.RunEnumeration(ctx); err != nil {
		// gologger.Fatal exits the process, so the runner is closed first: an
		// OnClose callback flushes the last batch of a dashboard upload, and
		// without this the failure path would drop it.
		if closeErr := naabuRunner.Close(); closeErr != nil {
			gologger.Error().Msgf("Couldn't close runner: %s\n", closeErr)
		}
		gologger.Fatal().Msgf("Could not run enumeration: %s\n", err)
	}
	if code := finishRun(naabuRunner, options); code != 0 {
		os.Exit(code)
	}
}

// finishedRunner is the part of the runner finishRun needs.
type finishedRunner interface {
	OutputError() error
	Close() error
}

// finishRun closes the runner and cleans up the resume config, then returns the
// exit status. The scan keeps going when an output file cannot be created, so
// the status is what tells a caller the file is missing: it is 1 then. The
// runner is closed first either way, so OnClose still runs (it flushes the last
// batch of a dashboard upload).
func finishRun(naabuRunner finishedRunner, options *runner.Options) int {
	outputErr := naabuRunner.OutputError()
	if err := naabuRunner.Close(); err != nil {
		gologger.Error().Msgf("Couldn't close runner: %s\n", err)
	}
	// The scan finished, so there is nothing to resume
	if options.ResumeCfg != nil {
		options.ResumeCfg.CleanupResumeConfig()
	}
	if outputErr != nil {
		// straight to stderr: -silent lowers the logger to LevelSilent, which
		// filters an Error message, and the failed path is what the run has to
		// say even then
		fmt.Fprintf(os.Stderr, "%s\n", outputErr)
		return 1
	}
	return 0
}

// setupOptionalAssetUpload is used to setup optional asset upload
// this is optional and only initialized when explicitly enabled
func setupOptionalAssetUpload(opts *runner.Options) *pdcp.UploadWriter {
	var mustEnable bool
	// enable on multiple conditions
	if opts.AssetUpload || opts.AssetFileUpload != "" || opts.AssetID != "" || opts.AssetName != "" || pdcp.EnableCloudUpload {
		mustEnable = true
	}
	a := aurora.NewAurora(!opts.NoColor)
	if !mustEnable {
		if !pdcp.HideAutoSaveMsg {
			gologger.Print().Msgf("[%s] UI Dashboard is disabled, Use -dashboard option to enable", a.BrightYellow("WRN"))
		}
		return nil
	}

	gologger.Info().Msgf("To view results in UI dashboard, visit https://cloud.projectdiscovery.io/assets upon completion.")
	h := &pdcpauth.PDCPCredHandler{}
	creds, err := h.GetCreds()
	if err != nil {
		if err != pdcpauth.ErrNoCreds && !pdcp.HideAutoSaveMsg {
			gologger.Verbose().Msgf("Could not get credentials for cloud upload: %s\n", err)
		}
		pdcpauth.CheckNValidateCredentials("naabu")
		return nil
	}
	writer, err := pdcp.NewUploadWriterCallback(context.Background(), creds)
	if err != nil {
		gologger.Error().Msgf("failed to setup UI dashboard: %s", err)
		return nil
	}
	if writer == nil {
		gologger.Error().Msgf("something went wrong, could not setup UI dashboard")
	}
	opts.OnResult = writer.GetWriterCallback()
	opts.OnClose = func() {
		writer.Close()
	}
	// add additional metadata
	if opts.AssetID != "" {
		// silently ignore
		writer.SetAssetID(opts.AssetID)
	}
	if opts.AssetName != "" {
		// silently ignore
		writer.SetAssetGroupName(opts.AssetName)
	}
	if opts.TeamID != "" {
		writer.SetTeamID(opts.TeamID)
	}
	return writer
}
