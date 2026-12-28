package runner

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/utils/env"
	fileutil "github.com/projectdiscovery/utils/file"
	sliceutil "github.com/projectdiscovery/utils/slice"
	"github.com/projectdiscovery/utils/structs"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	updateutils "github.com/projectdiscovery/utils/update"
)

var (
	PDCPApiKey = ""
	TeamIDEnv  = env.GetEnvOrDefault("PDCP_TEAM_ID", "")
)

// Options contains the configuration options for tuning
// the port enumeration process.
// nolint
type Options struct {
	Verbose        bool // Verbose flag indicates whether to show verbose output or not
	NoColor        bool // No-Color disables the colored output
	JSON           bool // JSON specifies whether to use json for output format or text file
	Silent         bool // Silent suppresses any extra text and only writes found host:port to screen
	DisableStdout  bool // DisableStdout suppresses stdout output (useful for SDK usage with OnResult callback)
	Stdin          bool // Stdin specifies whether stdin input was given to the process
	Verify         bool // Verify is used to check if the ports found were valid using CONNECT method
	Version        bool // Version specifies if we should just show version and exit
	Ping           bool // Ping uses ping probes to discover fastest active host and discover dead hosts
	Debug          bool // Prints out debug information
	ExcludeCDN     bool // Excludes ip of knows CDN ranges for full port scan
	Nmap           bool // Invoke nmap detailed scan on results (only when NmapCLI is provided)
	InterfacesList bool // InterfacesList show interfaces list

	Retries int // Retries is the number of retries for the port
	Rate    int // Rate is the rate of port scan requests
	// RateSet distinguishes an explicit -rate from the flag default, so the
	// connect-scan fallback only replaces a rate the user left alone. Without it
	// an explicit -rate 1000 (the SYN default) is silently raised to 1500.
	RateSet bool
	// Timeout        int                 // Timeout is the milliseconds to wait for ports to respond
	Timeout             time.Duration
	WarmUpTime          int                 // WarmUpTime between scan phases
	MaxRuntime          time.Duration       // MaxRuntime caps the port scan phase, 0 means no limit
	Host                goflags.StringSlice // Host is the single host or comma-separated list of hosts to find ports for
	HostsFile           string              // HostsFile is the file containing list of hosts to find port for
	Output              string              // Output is the file to write found ports to.
	ListOutputFields    bool                // OutputFields is the list of fields to output (comma separated)
	ExcludeOutputFields goflags.StringSlice // ExcludeOutputFields is the list of fields to exclude from the output
	Ports               string              // Ports is the ports to use for enumeration
	PortsFile           goflags.StringSlice // PortsFile is the file containing ports to use for enumeration
	ExcludePorts        goflags.StringSlice // ExcludePorts is the list of ports to exclude from enumeration
	ExcludeIps          string              // Ips or cidr to be excluded from the scan
	ExcludeIpsFile      string              // File containing Ips or cidr to exclude from the scan
	TopPorts            string              // Tops ports to scan
	PortThreshold       int                 // PortThreshold is the number of ports to find before skipping the host
	SourceIP            string              // SourceIP to use in TCP packets
	SourcePort          string              // Source Port to use in packets
	Interface           string              // Interface to use for TCP packets
	ConfigFile          string              // Config file contains a scan configuration
	NmapCLI             string              // Nmap command (has priority over config file)
	Threads             int                 // Internal worker threads
	// Deprecated: stats are automatically available through local endpoint
	EnableProgressBar bool // Enable progress bar
	// Deprecated: stats are automatically available through local endpoint (maybe used on cloud?)
	StatsInterval  int                 // StatsInterval is the number of seconds to display stats after
	ScanAllIPS     bool                // Scan all the ips
	IPVersion      goflags.StringSlice // IP Version to use while resolving hostnames
	ScanType       string              // Scan Type
	ConnectPayload string              // Payload to use with CONNECT scan types
	Proxy          string              // Socks5 proxy
	ProxyAuth      string              // Socks5 proxy authentication (username:password)
	Resolvers      string              // Resolvers (comma separated or file)
	baseResolvers  []string
	DnsOrder       string          // DNS resolution order (p/l/lp/pl)
	SystemResolver bool            // Use system DNS resolver as fallback
	OnResult       result.ResultFn // callback on final host result
	OnReceive      result.ResultFn // callback on response receive
	CSV            bool
	// XMLOutput is an optional file path for nmap-compatible XML output ("-" for stdout)
	XMLOutput string
	// GrepOutput is an optional file path for nmap-compatible greppable output ("-" for stdout)
	GrepOutput string
	// OutputAll is a base name that expands to <base>.json, <base>.xml and <base>.gnmap
	OutputAll         string
	Resume            bool
	ResumeCfg         *ResumeCfg
	Stream            bool
	Passive           bool
	PassiveSources    goflags.StringSlice
	OutputCDN         bool // display cdn in use
	HealthCheck       bool
	OnlyHostDiscovery bool // Perform only host discovery
	ShowDeadHosts     bool // Report hosts that did not respond to discovery
	PortState         bool // Report closed and filtered TCP ports too
	// Deprecated: use WithHostDiscovery instead
	SkipHostDiscovery bool // Skip Host discovery
	WithHostDiscovery bool // Enable Host discovery
	TcpSynPingProbes  goflags.StringSlice
	TcpAckPingProbes  goflags.StringSlice
	// UdpPingProbes               goflags.StringSlice - planned
	// STcpInitPingProbes          goflags.StringSlice - planned
	IcmpEchoRequestProbe        bool
	IcmpTimestampRequestProbe   bool
	IcmpAddressMaskRequestProbe bool
	// IpProtocolPingProbes        goflags.StringSlice - planned
	ArpPing                   bool
	IPv6NeighborDiscoveryPing bool
	// HostDiscoveryIgnoreRST      bool - planned
	InputReadTimeout time.Duration
	DisableStdin     bool
	// ServiceDiscovery enables service discovery on found open ports (matches port number with service)
	ServiceDiscovery bool
	// ServiceVersion attempts to discover service running on open ports with active/passive probes
	ServiceVersion bool
	// ServiceVersionFast only probes port-hinted services (skips fallback)
	ServiceVersionFast bool
	// ServiceVersionTimeout is the per-probe timeout for service version detection
	ServiceVersionTimeout time.Duration
	// ServiceVersionWorkers is the number of concurrent workers for service version detection
	ServiceVersionWorkers int
	// ServiceProbesFile is an optional path to a custom nmap-service-probes file
	ServiceProbesFile string
	// UDPProbes enables port-scan-time UDP probing using the
	// nmap-service-probes data from a locally installed nmap. When set,
	// each UDP packet's payload is replaced with the highest-priority
	// probe known for the destination port, instead of an empty
	// datagram. A caller-supplied connect payload (-cp) still wins.
	UDPProbes bool
	// ReversePTR lookup for ips
	ReversePTR bool
	//DisableUpdateCheck disables automatic update check
	DisableUpdateCheck bool
	// MetricsPort with statistics
	MetricsPort int

	NetworkPolicyOptions *networkpolicy.Options
	// PdcpAuth for projectdiscovery cloud
	PdcpAuth string
	// PdcpAuthCredFile for projectdiscovery cloud
	PdcpAuthCredFile string
	// AssetUpload for projectdiscovery cloud
	AssetUpload bool
	// TeamID for projectdiscovery cloud
	TeamID string
	// AssetID for projectdiscovery cloud
	AssetID string
	// AssetName for projectdiscovery cloud
	AssetName string
	// AssetFileUpload for projectdiscovery cloud
	AssetFileUpload string
	// OnClose adds a callback function that is invoked when naabu is closed
	// to be exact at end of existing closures
	OnClose func()

	// SmartScan enables predictive port scanning: after the initial scan,
	// a correlation model predicts additional likely-open ports per host.
	SmartScan bool
	// NoPortPriority disables tiered scan ordering, restoring a single uniform
	// Blackrock permutation over the whole (host, port) space.
	//
	// Tiered ordering scans the nmap top-100, then the rest of the top-1000,
	// then everything else, randomising within each tier. That keeps the most
	// likely open ports early regardless of how wide the range is, which a single
	// uniform permutation cannot do. Disable it to get a completely uniform probe
	// distribution across the range.
	NoPortPriority bool
	// PredictionThreshold is the minimum confidence percentage (0–100) to
	// act on a port prediction (default 20, meaning 20%).
	PredictionThreshold int

	// TimingTemplate is an nmap-style timing level (0 paranoid .. 5 insane)
	// that presets rate/retries/timeout/warm-up/threads. T3 is the default and
	// matches naabu's historical behaviour.
	TimingTemplate int

	// Shard / ShardTotal split the scan space across distributed nodes
	// (masscan-style "X/Y", 1-based): node Shard of ShardTotal scans only its
	// slice of the (host, port) space. ShardTotal == 0 disables sharding.
	Shard      int
	ShardTotal int

	// Seed fixes the blackrock shuffle seed for reproducible scans. It must be
	// identical across nodes when sharding so the slices are disjoint and
	// complete. SeedSet distinguishes an explicit -seed (including 0) from an unset
	// flag, so 0 is a usable reproducible seed rather than "random".
	Seed    int64
	SeedSet bool

	// TxWorkers is the number of parallel transmit goroutines (each with its
	// own raw socket, batch buffer and rate slice) used by the fast SYN sender.
	// >1 overcomes the single-core send ceiling. Default 1 (unchanged behaviour).
	TxWorkers int
}

// ParseOptions parses the command line flags provided by a user
func ParseOptions() *Options {
	options := &Options{}
	var cfgFile string
	var shardArg string
	var seedArg int

	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(`Naabu is a port scanning tool written in Go that allows you to enumerate open ports for hosts in a fast and reliable manner.`)

	flagSet.CreateGroup("input", "Input",
		flagSet.StringSliceVarP(&options.Host, "host", "", nil, "hosts to scan ports for (comma-separated)", goflags.NormalizedStringSliceOptions),
		flagSet.StringVarP(&options.HostsFile, "l", "list", "", "list of hosts to scan ports (file)"),
		flagSet.StringVarP(&options.ExcludeIps, "eh", "exclude-hosts", "", "hosts to exclude from the scan (comma-separated)"),
		flagSet.StringVarP(&options.ExcludeIpsFile, "ef", "exclude-file", "", "list of hosts to exclude from scan (file)"),
	)

	flagSet.CreateGroup("port", "Port",
		flagSet.StringVarP(&options.Ports, "p", "port", "", "ports to scan (80,443, 100-200)"),
		flagSet.StringVarP(&options.TopPorts, "tp", "top-ports", "", "top ports to scan (default 100) [full,100,1000]"),
		flagSet.StringSliceVarP(&options.ExcludePorts, "ep", "exclude-ports", nil, "ports to exclude from scan (file or comma-separated)", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&options.PortsFile, "pf", "ports-file", nil, "list of ports to scan (file or comma-separated)", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.IntVarP(&options.PortThreshold, "pts", "port-threshold", 0, "port threshold to skip port scan for the host"),
		flagSet.BoolVarP(&options.ExcludeCDN, "ec", "exclude-cdn", false, "skip full port scans for CDN/WAF (only scan for port 80,443)"),
		flagSet.BoolVarP(&options.OutputCDN, "cdn", "display-cdn", false, "display cdn in use"),
	)

	flagSet.CreateGroup("rate-limit", "Rate-limit",
		flagSet.IntVar(&options.Threads, "c", DefaultThreadsNum, "general internal worker threads (0 uses the default)"),
		flagSet.IntVar(&options.Rate, "rate", DefaultRateSynScan, "packets to send per second"),
		flagSet.IntVarP(&options.TxWorkers, "tx-workers", "tw", 1, "parallel transmit workers for the fast SYN sender"),
	)

	flagSet.CreateGroup("update", "Update",
		flagSet.CallbackVarP(GetUpdateCallback(), "update", "up", "update naabu to latest version"),
		flagSet.BoolVarP(&options.DisableUpdateCheck, "disable-update-check", "duc", false, "disable automatic naabu update check"),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&options.Output, "output", "o", "", "file to write output to (optional)"),
		flagSet.BoolVarP(&options.ListOutputFields, "list-output-fields", "lof", false, "list of fields to output (comma separated)"),
		flagSet.StringSliceVarP(&options.ExcludeOutputFields, "exclude-output-fields", "eof", nil, "exclude output fields output based on a condition", goflags.NormalizedOriginalStringSliceOptions),
		flagSet.BoolVarP(&options.JSON, "json", "j", false, "write output in JSON lines format"),
		flagSet.BoolVar(&options.CSV, "csv", false, "write output in csv format"),
		flagSet.StringVarP(&options.XMLOutput, "xml-output", "oX", "", "write nmap-compatible XML output to file (- for stdout)"),
		flagSet.StringVarP(&options.GrepOutput, "grep-output", "oG", "", "write nmap-compatible greppable output to file (- for stdout)"),
		flagSet.StringVarP(&options.OutputAll, "output-all", "oA", "", "write json, xml and greppable output to <basename>.{json,xml,gnmap}"),
		flagSet.BoolVar(&options.PortState, "port-state", false, "also report closed and filtered tcp ports"),
	)

	flagSet.CreateGroup("config", "Configuration",
		flagSet.StringVar(&cfgFile, "config", "", "path to the naabu configuration file (default $HOME/.config/naabu/config.yaml)"),
		flagSet.BoolVarP(&options.ScanAllIPS, "sa", "scan-all-ips", false, "scan all the IP's associated with DNS record"),
		flagSet.StringSliceVarP(&options.IPVersion, "iv", "ip-version", []string{scan.IPv4, scan.IPv6}, "ip version to scan of hostname (4,6) - (default 4,6)", goflags.NormalizedStringSliceOptions),
		flagSet.StringVarP(&options.ScanType, "s", "scan-type", ConnectScan, "type of port scan (SYN/CONNECT)"),
		flagSet.StringVar(&options.SourceIP, "source-ip", "", "source ip and port (x.x.x.x:yyy - might not work on OSX) "),
		flagSet.StringVarP(&options.ConnectPayload, "cp", "connect-payload", "", "payload to send in CONNECT scans (optional)"),
		flagSet.BoolVarP(&options.InterfacesList, "il", "interface-list", false, "list available interfaces and public ip"),
		flagSet.StringVarP(&options.Interface, "i", "interface", "", "network Interface to use for port scan"),
		flagSet.BoolVar(&options.Nmap, "nmap", false, "invoke nmap scan on targets (nmap must be installed) - Deprecated"),
		flagSet.StringVar(&options.NmapCLI, "nmap-cli", "", "nmap command to run on found results (example: -nmap-cli 'nmap -sV')"),
		flagSet.StringVar(&options.Resolvers, "r", "", "list of custom resolver dns resolution (comma separated or from file)"),
		flagSet.StringVar(&options.Proxy, "proxy", "", "socks5 proxy (ip:port / fqdn:port)"),
		flagSet.StringVar(&options.ProxyAuth, "proxy-auth", "", "socks5 proxy authentication (username:password)"),
		flagSet.StringVar(&options.DnsOrder, "dns-order", "l", "dns resolution order (p/l/lp/pl)"),
		flagSet.BoolVarP(&options.SystemResolver, "system-resolver", "sr", false, "use system DNS as fallback resolver"),
		flagSet.BoolVar(&options.Resume, "resume", false, "resume scan using resume.cfg"),
		flagSet.BoolVar(&options.Stream, "stream", false, "stream mode (disables resume, nmap, verify, retries, shuffling, etc)"),
		flagSet.BoolVar(&options.Passive, "passive", false, "display passive open ports using shodan internetdb api (automatically enables stream mode)"),
		flagSet.StringSliceVar(&options.PassiveSources, "passive-source", nil, "passive sources to query (shodan-idb,shodan,fofa; default shodan-idb, enables -passive)", goflags.NormalizedStringSliceOptions),
		flagSet.DurationVarP(&options.InputReadTimeout, "input-read-timeout", "irt", time.Duration(3*time.Minute), "timeout on input read"),
		flagSet.BoolVar(&options.DisableStdin, "no-stdin", false, "Disable Stdin processing"),
	)

	flagSet.CreateGroup("host-discovery", "Host-Discovery",
		flagSet.BoolVarP(&options.OnlyHostDiscovery, "host-discovery", "sn", false, "Perform Only Host Discovery"),
		flagSet.BoolVar(&options.ShowDeadHosts, "show-dead", false, "show hosts that did not respond to host discovery (requires host discovery)"),
		// Deprecated: use WithHostDiscovery instead
		flagSet.BoolVarP(&options.SkipHostDiscovery, "skip-host-discovery", "Pn", false, "Skip Host discovery"),
		flagSet.BoolVarP(&options.WithHostDiscovery, "with-host-discovery", "wn", false, "Enable Host discovery"),
		flagSet.StringSliceVarP(&options.TcpSynPingProbes, "probe-tcp-syn", "ps", nil, "TCP SYN Ping (enables host discovery)", goflags.StringSliceOptions),
		flagSet.StringSliceVarP(&options.TcpAckPingProbes, "probe-tcp-ack", "pa", nil, "TCP ACK Ping (enables host discovery)", goflags.StringSliceOptions),
		flagSet.BoolVarP(&options.IcmpEchoRequestProbe, "probe-icmp-echo", "pe", false, "ICMP echo request Ping (enables host discovery)"),
		flagSet.BoolVarP(&options.IcmpTimestampRequestProbe, "probe-icmp-timestamp", "pp", false, "ICMP timestamp request Ping (enables host discovery)"),
		flagSet.BoolVarP(&options.IcmpAddressMaskRequestProbe, "probe-icmp-address-mask", "pm", false, "ICMP address mask request Ping (enables host discovery)"),
		flagSet.BoolVarP(&options.ArpPing, "arp-ping", "arp", false, "ARP ping (enables host discovery)"),
		flagSet.BoolVarP(&options.IPv6NeighborDiscoveryPing, "nd-ping", "nd", false, "IPv6 Neighbor Discovery (enables host discovery)"),
		flagSet.BoolVar(&options.ReversePTR, "rev-ptr", false, "Reverse PTR lookup for input ips"),
		// The following flags are left as placeholder
		// flagSet.StringSliceVarP(&options.IpProtocolPingProbes, "probe-ip-protocol", "po", []string{}, "IP Protocol Ping"),
		// flagSet.StringSliceVarP(&options.UdpPingProbes, "probe-udp", "pu", []string{}, "UDP Ping"),
		// flagSet.StringSliceVarP(&options.STcpInitPingProbes, "probe-stcp-init", "py", []string{}, "SCTP INIT Ping"),
		// flagSet.BoolVarP(&options.HostDiscoveryIgnoreRST, "discovery-ignore-rst", "irst", false, "Ignore RST packets during host discovery"),
	)

	flagSet.CreateGroup("services-discovery", "Services-Discovery",
		flagSet.BoolVarP(&options.ServiceDiscovery, "service-discovery", "sD", false, "display the service name for open ports"),
		flagSet.BoolVarP(&options.ServiceVersion, "service-version", "sV", false, "Service Version"),
		flagSet.BoolVar(&options.ServiceVersionFast, "sV-fast", false, "only probe port-hinted services (faster)"),
		flagSet.DurationVar(&options.ServiceVersionTimeout, "sV-timeout", 5*time.Second, "timeout for service version probes (0 uses the default)"),
		flagSet.IntVar(&options.ServiceVersionWorkers, "sV-workers", 25, "number of concurrent service version workers (0 uses the default)"),
		flagSet.StringVar(&options.ServiceProbesFile, "sV-probes", "", "custom nmap-service-probes file path (auto-detected from local nmap install if empty)"),
		flagSet.BoolVarP(&options.UDPProbes, "udp-probes", "uP", false, "send protocol-specific payloads on UDP scans using nmap-service-probes"),
	)

	flagSet.CreateGroup("optimization", "Optimization",
		flagSet.IntVar(&options.Retries, "retries", DefaultRetriesSynScan, "number of retries for the port scan (0 uses the default)"),
		flagSet.Var(newMillisecondDuration(&options.Timeout, DefaultPortTimeoutSynScan), "timeout", "time to wait before timing out (e.g. 500ms, 2s; a bare number is milliseconds; 0 uses the scan type default)"),
		flagSet.IntVar(&options.WarmUpTime, "warm-up-time", defaultWarmUpTime, "time in seconds between scan phases (0 uses the default)"),
		flagSet.DurationVarP(&options.MaxRuntime, "max-runtime", "mrt", 0, "stop sending port scan probes after this long and report results so far (e.g. 10m, 0 = no limit)"),
		flagSet.IntVarP(&options.TimingTemplate, "timing", "T", DefaultTimingTemplate, "timing template, higher is faster (0-5)"),
		flagSet.BoolVar(&options.Ping, "ping", false, "ping probes for verification of host"),
		flagSet.BoolVar(&options.Verify, "verify", false, "validate the ports again with TCP verification"),
		flagSet.BoolVarP(&options.SmartScan, "smart-scan", "ss", false, "predictive port scanning using port correlation model (not compatible with stream mode)"),
		flagSet.IntVarP(&options.PredictionThreshold, "prediction-threshold", "pt", 20, "minimum confidence for port predictions (0-100%)"),
		flagSet.BoolVarP(&options.NoPortPriority, "no-port-priority", "npp", false, "disable tiered port ordering (scan the whole range in one uniform random order)"),
		flagSet.StringVar(&shardArg, "shard", "", "distributed scan slice as index/total, 1-based (e.g. 1/4)"),
		flagSet.IntVar(&seedArg, "seed", 0, "seed for scan randomization, must match across shards (default random)"),
	)

	flagSet.CreateGroup("debug", "Debug",
		flagSet.BoolVarP(&options.HealthCheck, "hc", "health-check", false, "run diagnostic check up"),
		flagSet.BoolVar(&options.Debug, "debug", false, "display debugging information"),
		flagSet.BoolVarP(&options.Verbose, "v", "verbose", false, "display verbose output"),
		flagSet.BoolVarP(&options.NoColor, "nc", "no-color", false, "disable colors in CLI output"),
		flagSet.BoolVar(&options.Silent, "silent", false, "display only results in output"),
		flagSet.BoolVar(&options.Version, "version", false, "display version of naabu"),
		flagSet.BoolVar(&options.EnableProgressBar, "stats", false, "display stats of the running scan (deprecated)"),
		flagSet.IntVarP(&options.StatsInterval, "stats-interval", "si", DefautStatsInterval, "number of seconds to wait between showing a statistics update (deprecated)"),
		flagSet.IntVarP(&options.MetricsPort, "metrics-port", "mp", 63636, "port to expose naabu metrics on (setting it starts the endpoint, 0 disables it)"),
	)

	flagSet.CreateGroup("cloud", "Cloud",
		flagSet.DynamicVar(&options.PdcpAuth, "auth", "true", "configure projectdiscovery cloud (pdcp) api key"),
		flagSet.StringVarP(&options.PdcpAuthCredFile, "auth-config", "ac", "", "configure projectdiscovery cloud (pdcp) api key credential file"),
		flagSet.BoolVarP(&options.AssetUpload, "dashboard", "pd", false, "upload / view output in projectdiscovery cloud (pdcp) UI dashboard"),
		flagSet.StringVarP(&options.TeamID, "team-id", "tid", TeamIDEnv, "upload asset results to given team id (optional)"),
		flagSet.StringVarP(&options.AssetID, "asset-id", "aid", "", "upload new assets to existing asset id (optional)"),
		flagSet.StringVarP(&options.AssetName, "asset-name", "aname", "", "assets group name to set (optional)"),
		flagSet.StringVarP(&options.AssetFileUpload, "dashboard-upload", "pdu", "", "upload naabu output file (jsonl) in projectdiscovery cloud (pdcp) UI dashboard"),
	)

	_ = flagSet.Parse()

	if options.ListOutputFields {
		fields, err := structs.GetStructFields(Result{})
		if err != nil {
			gologger.Fatal().Msgf("Could not get struct fields: %s\n", err)
		}
		for _, field := range fields {
			fmt.Println(field)
		}
		os.Exit(0)
	}

	if cfgFile != "" {
		if !fileutil.FileExists(cfgFile) {
			gologger.Fatal().Msgf("given config file '%s' does not exist", cfgFile)
		}
		// A key the flag set does not know is dropped by the merge, so the option
		// keeps its default while the run looks configured. Refuse it instead.
		if err := validateConfigKeys(flagSet, cfgFile); err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
		// merge config file with flags
		if err := flagSet.MergeConfigFile(cfgFile); err != nil {
			gologger.Fatal().Msgf("Could not read config: %s\n", err)
		}
	}

	targets, err := positionalTargets(flagSet.CommandLine.Args())
	if err != nil {
		gologger.Fatal().Msgf("%s\n", err)
	}
	if len(targets) > 0 {
		hostFlagSet := false
		flagSet.CommandLine.Visit(func(f *flag.Flag) {
			if f.Name == "host" {
				hostFlagSet = true
			}
		})
		if !hostFlagSet {
			options.Host = nil
		}
	}
	for _, target := range targets {
		if err := options.Host.Set(target); err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
	}

	if options.PdcpAuthCredFile != "" {
		pdcpauth.PDCPCredFile = options.PdcpAuthCredFile
		pdcpauth.PDCPDir = filepath.Dir(pdcpauth.PDCPCredFile)
	}

	// api key hierarchy: cli flag > env var > .pdcp/credential file
	if options.PdcpAuth == "true" {
		AuthWithPDCP()
	} else if len(options.PdcpAuth) == 36 {
		PDCPApiKey = options.PdcpAuth
		ph := pdcpauth.PDCPCredHandler{}
		if _, err := ph.GetCreds(); err == pdcpauth.ErrNoCreds {
			apiServer := env.GetEnvOrDefault("PDCP_API_SERVER", pdcpauth.DefaultApiServer)
			if validatedCreds, err := ph.ValidateAPIKey(PDCPApiKey, apiServer, "naabu"); err == nil {
				_ = ph.SaveCreds(validatedCreds)
			}
		}
	}

	if options.HealthCheck {
		gologger.Print().Msgf("%s\n", DoHealthCheck(options, flagSet))
		os.Exit(0)
	}

	if env.GetEnvOrDefault("DISABLE_STDOUT", "") != "" {
		options.DisableStdout = true
	}

	options.Stdin = options.readsStdin(fileutil.HasStdin())

	options.ResumeCfg = NewResumeCfg()
	if options.ShouldLoadResume() {
		if err := options.ResumeCfg.ConfigureResume(); err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
	}
	options.expandOutputAll()
	options.configureOutput()
	// Show the user the banner
	showBanner()

	if options.Version {
		gologger.Info().Msgf("Current Version: %s\n", Version)
		os.Exit(0)
	}

	if !options.DisableUpdateCheck {
		latestVersion, err := updateutils.GetToolVersionCallback("naabu", Version)()
		if err != nil {
			gologger.Verbose().Msgf("naabu version check failed: %v", err.Error())
		} else {
			gologger.Info().Msgf("Current naabu version %v %v", Version, updateutils.GetVersionDescription(Version, latestVersion))
		}
	}

	// Show network configuration and exit if the user requested it
	if options.InterfacesList {
		err := showNetworkInterfaces()
		if err != nil {
			gologger.Error().Msgf("Could not get network interfaces: %s\n", err)
		}
		os.Exit(0)
	}

	options.Seed = int64(seedArg)
	if shardArg != "" {
		idx, total, err := parseShard(shardArg)
		if err != nil {
			gologger.Fatal().Msgf("Program exiting: %s\n", err)
		}
		options.Shard, options.ShardTotal = idx, total
	}

	// Apply the timing template before validation so the connect-scan rate
	// adjustments in ValidateOptions see the resolved values. Collect the flags the
	// user actually set so the template only fills the ones left untouched, even
	// when an explicit value coincides with the compile-time default.
	setFlags := make(map[string]struct{})
	flagSet.CommandLine.Visit(func(f *flag.Flag) { setFlags[f.Name] = struct{}{} })
	// A key supplied by the config file is merged straight into the flag value
	// without going through the command line, so Visit cannot see it. That broke
	// every later "was it set" decision: the timing template overwrote a config
	// rate, retries, timeout, warm-up-time or c with its preset, a config seed was
	// ignored by the shard seed, and a config metrics port left the endpoint off.
	// The keys are read back out of the file rather than inferred from the flag
	// values, so a key set to its default still counts as user-supplied.
	if cfgFile != "" {
		for _, name := range configFileKeys(cfgFile) {
			setFlags[name] = struct{}{}
		}
	}
	// flagSet.Parse merges the default config file on its own, without -config,
	// so its keys count as user-supplied too.
	if defaultCfg, err := flagSet.GetConfigFilePath(); err == nil {
		for _, name := range configFileKeys(defaultCfg) {
			setFlags[name] = struct{}{}
		}
	}
	options.applyTimingTemplate(setFlags)
	if _, ok := setFlags["seed"]; ok {
		options.SeedSet = true
	}
	if _, ok := setFlags["rate"]; ok {
		options.RateSet = true
	}
	options.enableMetricsIfPortSet(setFlags)

	// Validate the options passed by the user and if any
	// invalid options have been used, exit.
	err = options.ValidateOptions()
	if err != nil {
		gologger.Fatal().Msgf("Program exiting: %s\n", err)
	}

	return options
}

// configFileKeys returns the top-level keys of a config file, which is the flat
// map of flag names goflags merges into the flag values. It reads the keys
// instead of comparing flag values with their defaults so that a key set to its
// default value is still recognised as supplied by the file. Lines inside a
// nested block are indented and skipped, as are comments and blank lines.
func configFileKeys(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	var keys []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' || line[0] == '-' {
			continue
		}
		key, _, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		if key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

// positionalTargets returns the targets given as arguments. Flag parsing stops
// at the first target, so a flag after it would silently become a target while
// the flag itself is ignored.
func positionalTargets(args []string) ([]string, error) {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return nil, fmt.Errorf("flag %s given after a target: put flags before targets", arg)
		}
	}
	return args, nil
}

// ShouldLoadResume resume file
func (options *Options) ShouldLoadResume() bool {
	return options.Resume && fileutil.FileExists(DefaultResumeFilePath())
}

func (options *Options) shouldDiscoverHosts() bool {
	return (options.OnlyHostDiscovery || options.WithHostDiscovery) && !options.Passive && scan.PkgRouter != nil
}

func (options *Options) hasProbes() bool {
	//nolint
	return options.ArpPing || options.IPv6NeighborDiscoveryPing || options.IcmpAddressMaskRequestProbe ||
		options.IcmpEchoRequestProbe || options.IcmpTimestampRequestProbe || len(options.TcpAckPingProbes) > 0 ||
		len(options.TcpSynPingProbes) > 0
}

func (options *Options) shouldUseRawPackets() bool {
	return isOSSupported() && privileges.IsPrivileged && options.ScanType == SynScan && scan.PkgRouter != nil
}

// hasPortList reports whether the user chose the ports to scan with -p, -pf or
// -tp. The port of a host:port target is scanned only when this is not the case.
func (options *Options) hasPortList() bool {
	return options.Ports != "" || len(options.PortsFile) > 0 || options.TopPorts != ""
}

// hasUDPPorts reports whether the user's port specification includes at least
// one UDP port (i.e. a segment starting with "u:"). This is used at validation
// time, before ParsePorts has expanded the port list, so we inspect the raw
// strings rather than the parsed []*port.Port slice.
func (options *Options) hasUDPPorts() bool {
	// Check inline -p flag
	if strings.Contains(options.Ports, "u:") {
		return true
	}
	// Check -pf (ports file) entries — each element may itself be a
	// comma-separated list, so we search for the "u:" prefix in the joined string.
	for _, pf := range options.PortsFile {
		if strings.Contains(pf, "u:") {
			return true
		}
	}
	return false
}

// readsStdin reports whether targets are read from stdin. As in httpx, stdin
// is read only when no other input is given: an idle stdin pipe (cron, CI, a
// parent process) would otherwise hold the scan for -irt and then abort it.
func (options *Options) readsStdin(hasStdin bool) bool {
	return !options.DisableStdin && len(options.Host) == 0 && options.HostsFile == "" && hasStdin
}

func (options *Options) ShouldScanIPv4() bool {
	return sliceutil.Contains(options.IPVersion, "4")
}

func (options *Options) ShouldScanIPv6() bool {
	return sliceutil.Contains(options.IPVersion, "6")
}

// GetTimeout returns the port timeout, falling back to the scan type default
// when it is below minTimeout. Explicit values are honored as-is.
func (options *Options) GetTimeout() time.Duration {
	if options.Timeout < minTimeout {
		if options.ScanType == SynScan {
			return DefaultPortTimeoutSynScan
		}
		return DefaultPortTimeoutConnectScan
	}
	return options.Timeout
}

// enableMetricsIfPortSet starts the metrics endpoint when -mp is given, so it
// no longer needs the deprecated -stats. The default port alone keeps it off,
// which keeps parallel runs from all binding a port nobody asked for.
//
// Stream active mode has no stats path, so -mp is ignored there with a warning
// instead of failing a run that worked before this flag was tied to -stats.
func (options *Options) enableMetricsIfPortSet(setFlags map[string]struct{}) {
	_, long := setFlags["metrics-port"]
	_, short := setFlags["mp"]
	if !long && !short {
		return
	}
	// Zero is the documented way to say "no endpoint", so it must not turn the
	// stats endpoint on and trip the stream-mode validation that follows.
	if options.MetricsPort == 0 {
		return
	}
	// Passive mode turns stream on in validation, after this runs, so it has to
	// be checked here too: a metrics port from the config file would otherwise
	// enable the stats the stream path rejects, and the run would die on
	// "stats not supported in stream active mode" instead of ignoring the port.
	if options.Stream || options.Passive || len(options.PassiveSources) > 0 {
		gologger.Warning().Msgf("-mp is ignored in stream active mode: the metrics endpoint is not available there\n")
		return
	}
	options.EnableProgressBar = true
}
