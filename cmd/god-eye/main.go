package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"god-eye/internal/ai"
	"god-eye/internal/config"
	"god-eye/internal/diff"
	"god-eye/internal/modules/all"
	"god-eye/internal/nucleitpl"
	"god-eye/internal/output"
	"god-eye/internal/pipeline"
	gohttp "god-eye/internal/http"
	"god-eye/internal/proxyconf"
	"god-eye/internal/scanner"
	"god-eye/internal/scan"
	"god-eye/internal/scheduler"
	"god-eye/internal/sources"
	"god-eye/internal/store"
	"god-eye/internal/tui"
	"god-eye/internal/validator"
	"god-eye/internal/wizard"
)

var _ = diff.Compute // ensure diff import is kept in the dependency graph

// rootCmdRef is set by main() so helpers can query which flags cobra saw
// explicitly on the command line (via Flags().Changed).
var rootCmdRef *cobra.Command

func main() {
	var cfg config.Config

	rootCmd := &cobra.Command{
		Use:   "god-eye -d <domain> [flags]",
		Short: "AI-powered attack surface discovery & security analysis",
		Long: `God's Eye - AI-powered attack surface discovery & security analysis tool written in Go

Examples:
  god-eye -d example.com                    Basic scan with all features
  god-eye -d example.com --no-brute         Skip DNS brute-force
  god-eye -d example.com --active           Only show active (HTTP 2xx/3xx)
  god-eye -d example.com -o out.json -f json Export to JSON
  god-eye -d example.com -r 1.1.1.1,8.8.8.8 Custom resolvers
  god-eye -d example.com -p 80,443,8080     Custom ports to scan
  god-eye -d example.com --json             JSON output to stdout
  god-eye -d example.com -s                 Silent mode (subdomains only)
  god-eye -d example.com --stealth moderate Moderate stealth (evasion mode)
  god-eye -d example.com --stealth paranoid Maximum stealth (very slow)`,
		Run: func(cmd *cobra.Command, args []string) {
			// If no target given and stdin is a TTY, launch the interactive wizard.
			// Explicit --wizard also triggers it even with a target present (user
			// wants to review defaults).
			if (cfg.Domain == "" && wizard.IsInteractive()) || cfg.Wizard {
				if err := runWizard(&cfg); err != nil {
					if err == wizard.ErrCancelled {
						fmt.Println(output.Yellow("cancelled."))
						os.Exit(130)
					}
					fmt.Println(output.Red("[-]"), "wizard:", err)
					os.Exit(1)
				}
			}

			if cfg.Domain == "" {
				fmt.Println(output.Red("[-]"), "Domain is required. Use -d flag.")
				cmd.Help()
				os.Exit(1)
			}

			// Validate and sanitize inputs
			cfg.Domain = validator.SanitizeDomain(cfg.Domain)
			domainValidator := validator.DefaultDomainValidator()
			if err := domainValidator.ValidateDomain(cfg.Domain); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid domain:", err.Error())
				os.Exit(1)
			}
			if err := validator.ValidateWordlistPath(cfg.Wordlist); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid wordlist path:", err.Error())
				os.Exit(1)
			}
			if err := validator.ValidateOutputPath(cfg.Output); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid output path:", err.Error())
				os.Exit(1)
			}
			if err := validator.ValidateResolvers(cfg.Resolvers); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid resolvers:", err.Error())
				os.Exit(1)
			}
			if err := proxyconf.Validate(cfg.Proxy); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid --proxy:", err.Error())
				os.Exit(1)
			}
			// Propagate proxy config to every HTTP client before anything
			// else spins up. This must happen after validation and before
			// the pipeline/scanner starts.
			if cfg.Proxy != "" {
				if err := gohttp.SetProxy(cfg.Proxy); err != nil {
					fmt.Println(output.Red("[-]"), "proxy (http factory):", err.Error())
					os.Exit(1)
				}
				if err := sources.SetProxy(cfg.Proxy); err != nil {
					fmt.Println(output.Red("[-]"), "proxy (sources):", err.Error())
					os.Exit(1)
				}
				if !cfg.Silent {
					fmt.Printf("%s Routing HTTP through %s\n",
						output.BoldCyan("⛓"), output.BoldWhite(proxyconf.Humanize(cfg.Proxy)))
				}
			}
			if err := validator.ValidateConcurrency(cfg.Concurrency); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid concurrency:", err.Error())
				os.Exit(1)
			}
			if err := validator.ValidateTimeout(cfg.Timeout); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid timeout:", err.Error())
				os.Exit(1)
			}

			// When --enable-ai is used, enable all advanced features by default
			if cfg.EnableAI {
				// Enable recursive discovery unless explicitly disabled
				if !cfg.NoRecursive {
					cfg.Recursive = true
				}
				// Enable deep analysis by default with AI
				if !cfg.AIDeepAnalysis {
					cfg.AIDeepAnalysis = true
				}
				// Enable cloud scanning unless explicitly disabled
				if !cfg.NoCloudScan {
					cfg.CloudScan = true
				}
				// Enable API scanning unless explicitly disabled
				if !cfg.NoAPIScan {
					cfg.APIScan = true
				}
				// Enable secrets scanning unless explicitly disabled
				if !cfg.NoSecrets {
					cfg.SecretsScan = true
				}
				// Enable tech scanning unless explicitly disabled
				if !cfg.NoTechScan {
					cfg.TechScan = true
				}
				// Enable ASN scanning unless explicitly disabled
				if !cfg.NoASNScan {
					cfg.ASNScan = true
				}
				// Enable vhost scanning unless explicitly disabled
				if !cfg.NoVHostScan {
					cfg.VHostScan = true
				}
			}

			// Legal disclaimer
			if !cfg.Silent && !cfg.JsonOutput {
				fmt.Println(output.Yellow("⚠️  LEGAL NOTICE:"), "This tool is for authorized security testing only.")
				fmt.Println(output.Dim("   Ensure you have explicit permission to scan"), output.BoldWhite(cfg.Domain))
				fmt.Println(output.Dim("   Unauthorized access is illegal. You accept all responsibility."))
				fmt.Println()
			}

			if cfg.UsePipeline || cfg.SaveState != "" {
				runPipeline(cfg)
				return
			}
			scanner.Run(cfg)
		},
	}

	rootCmd.Flags().StringVarP(&cfg.Domain, "domain", "d", "", "Target domain to enumerate")
	rootCmd.Flags().StringVarP(&cfg.Wordlist, "wordlist", "w", "", "Custom wordlist file path")
	rootCmd.Flags().IntVarP(&cfg.Concurrency, "concurrency", "c", 1000, "Number of concurrent workers")
	rootCmd.Flags().IntVarP(&cfg.Timeout, "timeout", "t", 5, "Timeout in seconds")
	rootCmd.Flags().StringVarP(&cfg.Output, "output", "o", "", "Output file path")
	rootCmd.Flags().StringVarP(&cfg.Format, "format", "f", "txt", "Output format (txt, json, csv)")
	rootCmd.Flags().BoolVarP(&cfg.Silent, "silent", "s", false, "Silent mode (only subdomains)")
	rootCmd.Flags().BoolVarP(&cfg.Verbose, "verbose", "v", false, "Verbose mode (show errors)")
	rootCmd.Flags().BoolVar(&cfg.NoBrute, "no-brute", false, "Disable DNS brute-force")
	rootCmd.Flags().BoolVar(&cfg.NoProbe, "no-probe", false, "Disable HTTP probing")
	rootCmd.Flags().BoolVar(&cfg.NoPorts, "no-ports", false, "Disable port scanning")
	rootCmd.Flags().BoolVar(&cfg.NoTakeover, "no-takeover", false, "Disable takeover detection")
	rootCmd.Flags().StringVarP(&cfg.Resolvers, "resolvers", "r", "", "Custom resolvers (comma-separated)")
	rootCmd.Flags().StringVarP(&cfg.Ports, "ports", "p", "", "Custom ports to scan (comma-separated)")
	rootCmd.Flags().BoolVar(&cfg.OnlyActive, "active", false, "Only show active subdomains (HTTP 2xx/3xx)")
	rootCmd.Flags().BoolVar(&cfg.JsonOutput, "json", false, "Output results as JSON to stdout")

	// AI flags
	rootCmd.Flags().BoolVar(&cfg.EnableAI, "enable-ai", false, "Enable AI-powered analysis with Ollama (includes CVE search)")
	rootCmd.Flags().StringVar(&cfg.AIUrl, "ai-url", "http://localhost:11434", "Ollama API URL")
	rootCmd.Flags().StringVar(&cfg.AIFastModel, "ai-fast-model", "qwen3:1.7b", "Fast triage model (Ollama tag)")
	rootCmd.Flags().StringVar(&cfg.AIDeepModel, "ai-deep-model", "qwen2.5-coder:14b", "Deep analysis model (Ollama tag, supports function calling)")
	rootCmd.Flags().BoolVar(&cfg.AICascade, "ai-cascade", true, "Use cascade (fast triage + deep analysis)")
	rootCmd.Flags().BoolVar(&cfg.AIDeepAnalysis, "ai-deep", false, "Enable deep AI analysis on all findings")
	rootCmd.Flags().BoolVar(&cfg.MultiAgent, "multi-agent", false, "Enable multi-agent orchestration (8 specialized AI agents)")

	// Stealth flags
	rootCmd.Flags().StringVar(&cfg.StealthMode, "stealth", "", "Stealth mode: light, moderate, aggressive, paranoid (reduces detection)")

	// v2 pipeline flags
	rootCmd.Flags().BoolVar(&cfg.UsePipeline, "pipeline", false, "Use v2 event-driven pipeline (experimental, parity with v1 verified by F0.7)")
	rootCmd.Flags().BoolVar(&cfg.Wizard, "wizard", false, "Force the interactive setup wizard even when -d is set")
	rootCmd.Flags().StringVar(&cfg.Profile, "profile", "", "Apply named scan profile (bugbounty, pentest, asm-continuous, stealth-max, quick)")
	rootCmd.Flags().StringVar(&cfg.ConfigFile, "config", "", "Path to YAML config file (overrides auto-discovery)")

	// Stash the rootCmd in a package var so runPipeline can check which
	// flags the user set explicitly (cobra is the only thing that knows).
	rootCmdRef = rootCmd
	rootCmd.Flags().BoolVar(&cfg.Live, "live", false, "Stream colorized scan events live to the terminal (v2 only)")
	rootCmd.Flags().IntVar(&cfg.LiveVerbosity, "live-verbosity", 1, "Live view verbosity: 0=findings-only, 1=normal, 2=noisy")
	rootCmd.Flags().StringVar(&cfg.AIProfile, "ai-profile", "", "AI tier: lean (16GB), balanced (32GB), heavy/max (64GB+). Overrides --ai-fast-model/--ai-deep-model unless those are also set explicitly.")
	rootCmd.Flags().BoolVar(&cfg.AIVerbose, "ai-verbose", false, "Log every Ollama query (model, prompt/response size, duration) to stderr")
	rootCmd.Flags().BoolVar(&cfg.AutoPullModels, "ai-auto-pull", true, "Auto-download missing Ollama models before the scan starts")
	rootCmd.Flags().BoolVar(&cfg.NucleiScan, "nuclei", false, "Run Nuclei-format YAML templates against every probed host")
	rootCmd.Flags().StringVar(&cfg.NucleiTemplates, "nuclei-templates", "", "Path to Nuclei templates directory (default: $NUCLEI_TEMPLATES, then ~/nuclei-templates, then ~/.god-eye/nuclei-templates)")
	rootCmd.Flags().BoolVar(&cfg.NucleiAutoDownload, "nuclei-auto-download", true, "Auto-download nuclei-templates ZIP from GitHub when no local dir is found")
	rootCmd.Flags().StringVar(&cfg.Proxy, "proxy", "", "Route outbound HTTP through a proxy. Supported: http://host:port, https://host:port, socks5://host:port, socks5h://host:port (Tor). Basic auth via http://user:pass@host.")
	rootCmd.Flags().DurationVar(&cfg.MonitorInterval, "monitor-interval", 0, "Run in continuous monitoring mode, re-scanning every N (e.g. 6h, 24h). Emits diffs.")
	rootCmd.Flags().StringVar(&cfg.MonitorWebhook, "monitor-webhook", "", "Webhook URL to POST diff reports to in monitoring mode")

	// Recursive discovery flags (enabled by default with --enable-ai)
	rootCmd.Flags().BoolVar(&cfg.Recursive, "recursive", false, "Enable recursive subdomain discovery with pattern learning")
	rootCmd.Flags().IntVar(&cfg.RecursiveDepth, "recursive-depth", 3, "Maximum recursion depth (1-5)")
	rootCmd.Flags().BoolVar(&cfg.NoRecursive, "no-recursive", false, "Disable recursive discovery (when using --enable-ai)")
	rootCmd.PersistentFlags().StringVar(&cfg.SaveState, "save-state", "", "Save full scan state to this path for later AI re-analysis (includes JS file cache)")

	// Advanced feature flags (all enabled by default with --enable-ai)
	rootCmd.Flags().BoolVar(&cfg.CloudScan, "cloud-scan", false, "Enable cloud asset discovery (S3, GCS, Azure)")
	rootCmd.Flags().BoolVar(&cfg.APIScan, "api-scan", false, "Enable API intelligence (GraphQL, Swagger)")
	rootCmd.Flags().BoolVar(&cfg.SecretsScan, "secrets-scan", false, "Enable passive credential discovery")
	rootCmd.Flags().BoolVar(&cfg.TechScan, "tech-scan", false, "Enable technology fingerprinting with CVE matching")
	rootCmd.Flags().BoolVar(&cfg.NoCloudScan, "no-cloud-scan", false, "Disable cloud scanning (when using --enable-ai)")
	rootCmd.Flags().BoolVar(&cfg.NoAPIScan, "no-api-scan", false, "Disable API scanning (when using --enable-ai)")
	rootCmd.Flags().BoolVar(&cfg.NoSecrets, "no-secrets", false, "Disable secrets scanning (when using --enable-ai)")
	rootCmd.Flags().BoolVar(&cfg.NoTechScan, "no-tech-scan", false, "Disable technology scanning (when using --enable-ai)")
	rootCmd.Flags().BoolVar(&cfg.ASNScan, "asn-scan", false, "Enable ASN/CIDR expansion discovery")
	rootCmd.Flags().BoolVar(&cfg.VHostScan, "vhost-scan", false, "Enable virtual host discovery")
	rootCmd.Flags().BoolVar(&cfg.NoASNScan, "no-asn-scan", false, "Disable ASN scanning (when using --enable-ai)")
	rootCmd.Flags().BoolVar(&cfg.NoVHostScan, "no-vhost-scan", false, "Disable virtual host scanning (when using --enable-ai)")

	// Database update subcommand
	updateDbCmd := &cobra.Command{
		Use:   "update-db",
		Short: "Update vulnerability databases (CISA KEV)",
		Long: `Downloads and updates local vulnerability databases:
  - CISA KEV (Known Exploited Vulnerabilities) - ~500KB, updated daily by CISA

The KEV database contains vulnerabilities that are actively exploited in the wild.
This data is used for instant, offline CVE lookups during scans.`,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(output.BoldCyan("🔄 Updating vulnerability databases..."))
			fmt.Println()

			// Update KEV
			fmt.Print(output.Dim("   Downloading CISA KEV catalog... "))
			kevStore := ai.GetKEVStore()
			if err := kevStore.Update(); err != nil {
				fmt.Println(output.Red("FAILED"))
				fmt.Printf("   %s %v\n", output.Red("Error:"), err)
				os.Exit(1)
			}

			version, count, date := kevStore.GetCatalogInfo()
			fmt.Println(output.Green("OK"))
			fmt.Printf("   %s %s vulnerabilities (v%s, released %s)\n",
				output.Green("✓"), output.BoldWhite(fmt.Sprintf("%d", count)), version, date)
			fmt.Println()
			fmt.Println(output.Green("✅ Database update complete!"))
			fmt.Println(output.Dim("   KEV data cached at: ~/.god-eye/kev.json"))
		},
	}
	rootCmd.AddCommand(updateDbCmd)

	// Database info subcommand
	dbInfoCmd := &cobra.Command{
		Use:   "db-info",
		Short: "Show vulnerability database status",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(output.BoldCyan("📊 Vulnerability Database Status"))
			fmt.Println()

			kevStore := ai.GetKEVStore()

			// Check if KEV needs update
			if kevStore.NeedUpdate() {
				fmt.Println(output.Yellow("⚠️  CISA KEV: Not downloaded or outdated"))
				fmt.Println(output.Dim("   Run 'god-eye update-db' to download"))
			} else {
				if err := kevStore.Load(); err != nil {
					fmt.Printf("%s CISA KEV: Error loading - %v\n", output.Red("❌"), err)
				} else {
					version, count, date := kevStore.GetCatalogInfo()
					fmt.Printf("%s CISA KEV: %s vulnerabilities\n", output.Green("✓"), output.BoldWhite(fmt.Sprintf("%d", count)))
					fmt.Printf("   Version: %s | Released: %s\n", version, date)
					fmt.Println(output.Dim("   Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog"))
				}
			}
		},
	}
	rootCmd.AddCommand(dbInfoCmd)

	// nuclei-update: force refresh of the auto-downloaded Nuclei template cache
	nucleiUpdateCmd := &cobra.Command{
		Use:   "nuclei-update",
		Short: "Download / refresh Nuclei YAML templates cache",
		Long: `Fetches the official projectdiscovery/nuclei-templates ZIP archive
and extracts every .yaml/.yml file into ~/.god-eye/nuclei-templates.

Safe to re-run: existing templates are overwritten in-place. The cache
is ~40MB on disk and ships thousands of detections that the compat
layer executes when --nuclei is on.`,
		Run: func(cmd *cobra.Command, args []string) {
			home, err := os.UserHomeDir()
			if err != nil {
				fmt.Println(output.Red("[-]"), "cannot find home dir:", err)
				os.Exit(1)
			}
			dest := home + "/.god-eye/nuclei-templates"

			fmt.Println(output.BoldCyan("📥 Refreshing Nuclei templates…"))
			fmt.Printf("   %s %s\n", output.Dim("destination:"), output.BoldWhite(dest))

			// Pull up the downloader. Inline import to keep the subcommand
			// lightweight when not invoked.
			dl := nucleitpl.NewDownloader()
			dl.Verbose = true
			if err := dl.Refresh(dest); err != nil {
				fmt.Println(output.Red("[-]"), "refresh failed:", err)
				os.Exit(1)
			}
			fmt.Println(output.Green("✓ Nuclei templates refreshed."))
		},
	}
	rootCmd.AddCommand(nucleiUpdateCmd)

	// analyze subcommand: AI-only replay on saved scan state
	analyzeCfg := scan.AnalyzeConfig{}
	var deepModels []string
	analyzeCmd := &cobra.Command{
		Use:   "analyze <state-file> [flags]",
		Short: "Run AI analysis on a saved scan state",
		Long: `Load a previously saved scan state file and run AI-powered analysis
(CVE correlation, secret validation, HTTP analysis, JS analysis, anomaly detection)
against one or more Ollama models.

Models can be specified with --deep flag. Repeat --deep for
multi-model comparison with --compare.

Examples:
  god-eye analyze /tmp/example.state --deep qwen3.5:122b
  god-eye analyze /tmp/example.state --deep qwen3.5:122b --deep llama3.3:70b --compare
  god-eye analyze /tmp/example.state --deep qwen3.5:122b --cascade=false
  god-eye analyze /tmp/example.state --cve-only
  god-eye analyze /tmp/example.state --js-only`,
		Args: cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			analyzeCfg.StatePath = args[0]
			analyzeCfg.AIURL = "http://localhost:11434"
			if cfg.AIUrl != "" {
				analyzeCfg.AIURL = cfg.AIUrl
			}
			analyzeCfg.Timeout = cfg.Timeout
			// Parse model configs from flags
			if len(deepModels) > 0 {
				for _, dm := range deepModels {
					analyzeCfg.ModelConfigs = append(analyzeCfg.ModelConfigs, scan.ModelConfig{
						FastModel: analyzeCfg.FastModel,
						DeepModel: dm,
						Cascade:   analyzeCfg.Cascade,
					})
				}
			} else {
				if !cmd.Flags().Changed("deep") {
					analyzeCfg.DeepModel = cfg.AIDeepModel
				}
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
			go func() {
				<-sigCh
				fmt.Println()
				fmt.Println(output.Yellow("⚠  Interrupted"))
				cancel()
			}()

			st, err := scan.RunAnalyze(ctx, analyzeCfg)
			if err != nil {
				fmt.Println(output.Red("[-]"), "analyze:", err)
				os.Exit(1)
			}

			// Output via standard pipeline
			hosts := st.All(ctx)
			if len(hosts) == 0 {
				fmt.Println(output.Yellow("⚠  No hosts loaded from state file"))
				return
			}

			// Print summary to stderr
			totalCVEs := 0
			totalSecrets := 0
			totalAIFindings := 0
			for _, h := range hosts {
				totalCVEs += len(h.CVEs)
				totalSecrets += len(h.Secrets)
				totalAIFindings += len(h.AIFindings)
			}
			fmt.Fprintf(os.Stderr, "\n%s Analysis complete: %d hosts, %d CVEs, %d secrets, %d AI findings\n",
				output.Green("✓"), len(hosts), totalCVEs, totalSecrets, totalAIFindings)

			// Serialize results to JSON if --json or -o is set
			if analyzeCfg.JSONOutput || analyzeCfg.OutputFile != "" {
				jsCachePath := analyzeCfg.StatePath + ".js-cache"
				snap, err := store.SnapshotFromStore(st, ctx, jsCachePath)
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s serialize: %v\n", output.Yellow("⚠"), err)
				} else {
					data, err := json.MarshalIndent(snap, "", "  ")
					if err != nil {
						fmt.Fprintf(os.Stderr, "%s marshal: %v\n", output.Yellow("⚠"), err)
					} else {
						if analyzeCfg.JSONOutput {
							fmt.Print(string(data))
						}
						if analyzeCfg.OutputFile != "" {
							dir := filepath.Dir(analyzeCfg.OutputFile)
							if err := os.MkdirAll(dir, 0755); err != nil {
								fmt.Fprintf(os.Stderr, "%s output dir: %v\n", output.Yellow("⚠"), err)
							} else if err := os.WriteFile(analyzeCfg.OutputFile, data, 0644); err != nil {
								fmt.Fprintf(os.Stderr, "%s write output: %v\n", output.Yellow("⚠"), err)
							} else {
								fmt.Fprintf(os.Stderr, "%s Results written to %s\n", output.Green("✓"), analyzeCfg.OutputFile)
							}
						}
					}
				}
			}
		},
	}
	analyzeCmd.Flags().StringArrayVar(&deepModels, "deep", nil, "Deep analysis model (Ollama tag). Repeatable for comparison.")
	analyzeCmd.Flags().StringVar(&analyzeCfg.FastModel, "fast", "qwen3:1.7b", "Fast triage model (Ollama tag)")
	analyzeCmd.Flags().BoolVar(&analyzeCfg.Cascade, "cascade", true, "Use cascade (fast triage + deep analysis)")
	analyzeCmd.Flags().BoolVar(&analyzeCfg.AIVerbose, "ai-verbose", false, "Verbose AI logging")
	analyzeCmd.Flags().BoolVar(&analyzeCfg.AutoPull, "ai-auto-pull", true, "Auto-download missing models")
	analyzeCmd.Flags().StringVar(&cfg.AIUrl, "ai-url", "http://localhost:11434", "Ollama API URL")
	analyzeCmd.Flags().BoolVar(&analyzeCfg.Compare, "compare", false, "Output unified comparison report for multi-model runs")
	analyzeCmd.Flags().BoolVar(&analyzeCfg.JSOnly, "js-only", false, "Only analyze JavaScript files")
	analyzeCmd.Flags().BoolVar(&analyzeCfg.CVEOnly, "cve-only", false, "Only run CVE correlation")
	analyzeCmd.Flags().BoolVar(&analyzeCfg.JSONOutput, "json", false, "Output results as JSON")
	analyzeCmd.Flags().StringVarP(&analyzeCfg.OutputFile, "output", "o", "", "Output file path")
	analyzeCmd.Flags().IntVarP(&cfg.Timeout, "timeout", "t", 60, "AI query timeout in seconds")
	analyzeCmd.Flags().BoolVarP(&cfg.Verbose, "verbose", "v", false, "Verbose output")
	rootCmd.AddCommand(analyzeCmd)

	// enum subcommand: enumeration-only scan, no AI analysis.
	// Shares config with root command — all enumeration flags (--no-brute,
	// --no-probe, --save-state, etc.) are inherited from the parent.
	enumCmd := &cobra.Command{
		Use:   "enum -d <domain> [flags]",
		Short: "Enumeration-only scan without AI analysis",
		Long: `Run the full enumeration pipeline (passive sources, DNS brute-force,
HTTP probing, tech fingerprinting, JS discovery) without AI analysis.
Results can be saved with --save-state for later replay via 'god-eye analyze'.

Enumeration-only scans are faster than full AI scans and produce state
files that can be analyzed offline or with different models.

Examples:
  god-eye enum -d target.com --save-state /tmp/state
  god-eye enum -d target.com --no-brute --no-probe --save-state /tmp/state
  god-eye enum -d target.com --stealth moderate -s --save-state /tmp/state`,
		Run: func(cmd *cobra.Command, args []string) {
			if cfg.Domain == "" {
				fmt.Println(output.Red("[-]"), "Domain is required. Use -d flag.")
				cmd.Help()
				os.Exit(1)
			}

			// Force AI off for enum-only scans
			cfg.EnableAI = false
			cfg.AIProfile = ""

			// Validate and sanitize inputs (subset of root validation)
			cfg.Domain = validator.SanitizeDomain(cfg.Domain)
			domainValidator := validator.DefaultDomainValidator()
			if err := domainValidator.ValidateDomain(cfg.Domain); err != nil {
				fmt.Println(output.Red("[-]"), "Invalid domain:", err.Error())
				os.Exit(1)
			}

			// Force pipeline mode (legacy scanner.Run doesn't support --save-state)
			cfg.UsePipeline = true

			runPipeline(cfg)
		},
	}
	enumCmd.Flags().StringVarP(&cfg.Domain, "domain", "d", "", "Target domain to enumerate")
	enumCmd.Flags().BoolVarP(&cfg.Silent, "silent", "s", false, "Silent mode (only subdomains)")
	enumCmd.Flags().BoolVarP(&cfg.Verbose, "verbose", "v", false, "Verbose mode (show errors)")
	enumCmd.Flags().BoolVar(&cfg.NoBrute, "no-brute", false, "Disable DNS brute-force")
	enumCmd.Flags().BoolVar(&cfg.NoProbe, "no-probe", false, "Disable HTTP probing")
	enumCmd.Flags().BoolVar(&cfg.NoPorts, "no-ports", false, "Disable port scanning")
	enumCmd.Flags().BoolVar(&cfg.NoRecursive, "no-recursive", false, "Disable recursive discovery")
	enumCmd.Flags().BoolVar(&cfg.NoTakeover, "no-takeover", false, "Disable takeover detection")
	enumCmd.Flags().BoolVar(&cfg.JsonOutput, "json", false, "Output results as JSON to stdout")
	enumCmd.Flags().StringVarP(&cfg.Output, "output", "o", "", "Output file path")
	enumCmd.Flags().StringVarP(&cfg.Format, "format", "f", "txt", "Output format (txt, json, csv)")
	enumCmd.Flags().BoolVar(&cfg.OnlyActive, "active", false, "Only show active subdomains (HTTP 2xx/3xx)")
	enumCmd.Flags().StringVar(&cfg.StealthMode, "stealth", "", "Stealth mode: light, moderate, aggressive, paranoid")
	enumCmd.Flags().StringVar(&cfg.Profile, "profile", "", "Apply named scan profile (bugbounty, pentest, asm-continuous, stealth-max, quick)")
	enumCmd.Flags().StringVar(&cfg.Proxy, "proxy", "", "Route outbound HTTP through a proxy")
	enumCmd.Flags().IntVarP(&cfg.Concurrency, "concurrency", "c", 1000, "Number of concurrent workers")
	enumCmd.Flags().IntVarP(&cfg.Timeout, "timeout", "t", 5, "Timeout in seconds for probes")
	enumCmd.Flags().StringVarP(&cfg.Resolvers, "resolvers", "r", "", "Custom resolvers (comma-separated)")
	enumCmd.Flags().StringVarP(&cfg.Ports, "ports", "p", "", "Custom ports to scan (comma-separated)")
	enumCmd.Flags().StringVarP(&cfg.Wordlist, "wordlist", "w", "", "Custom wordlist file path")
	enumCmd.Flags().BoolVar(&cfg.Live, "live", false, "Stream colorized scan events live to terminal")
	enumCmd.Flags().BoolVar(&cfg.Recursive, "recursive", false, "Enable recursive subdomain discovery with pattern learning")
	enumCmd.Flags().IntVar(&cfg.RecursiveDepth, "recursive-depth", 3, "Maximum recursion depth (1-5)")
	rootCmd.AddCommand(enumCmd)

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// runPipeline is the v2 entry point. Registers every adapter module, loads
// optional YAML + profile, and runs the event-driven pipeline under a
// signal-aware context.
func runPipeline(cfg config.Config) {
	// Side-effect registration of all adapter modules (F0.6).
	all.RegisterAll()

	// Load YAML config if present. --config wins over auto-discovery.
	path := cfg.ConfigFile
	if path == "" {
		path = config.FindConfigFile()
	}
	if path != "" {
		if y, err := config.LoadYAML(path); err != nil {
			fmt.Println(output.Red("[-]"), "config:", err.Error())
			os.Exit(1)
		} else if y != nil {
			config.ApplyYAML(&cfg, y)
		}
	}

	// Apply named scan profile if set.
	if cfg.Profile != "" {
		p, ok := config.ProfileByName(cfg.Profile)
		if !ok {
			fmt.Println(output.Red("[-]"), "unknown profile:", cfg.Profile)
			os.Exit(1)
		}
		config.ApplyProfile(&cfg, p)
		if !cfg.Silent {
			fmt.Printf("%s Profile %s applied: %s\n", output.Green("✓"), output.BoldCyan(p.Name), output.Dim(p.Description))
		}
	}

	// Apply AI tier profile (lean/balanced/heavy). Respects explicit
	// --ai-fast-model / --ai-deep-model overrides.
	if cfg.AIProfile != "" {
		p, ok := config.AIProfileByName(cfg.AIProfile)
		if !ok {
			fmt.Println(output.Red("[-]"), "unknown AI profile:", cfg.AIProfile,
				"— valid: lean, balanced, heavy")
			os.Exit(1)
		}
		overrideFast := rootCmdRef != nil && rootCmdRef.Flags().Changed("ai-fast-model")
		overrideDeep := rootCmdRef != nil && rootCmdRef.Flags().Changed("ai-deep-model")
		config.ApplyAIProfile(&cfg, p, overrideFast, overrideDeep)
		if !cfg.Silent {
			fmt.Printf("%s AI profile %s: %s\n",
				output.Green("✓"), output.BoldCyan(p.Name), output.Dim(p.Description))
			fmt.Printf("  %s %s  %s %s\n",
				output.Dim("triage:"), output.BoldWhite(cfg.AIFastModel),
				output.Dim("deep:"), output.BoldWhite(cfg.AIDeepModel))
		}
	}

	// Handle Ctrl-C gracefully. Set this up BEFORE the model-ensure step
	// so long downloads can be interrupted cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println()
		fmt.Println(output.Yellow("⚠  Interrupted — shutting down..."))
		cancel()
	}()

	// Ensure Ollama models are present before scan starts.
	if cfg.EnableAI && cfg.AutoPullModels {
		if err := ensureAIModels(ctx, &cfg); err != nil {
			if ctx.Err() == context.Canceled {
				os.Exit(130)
			}
			fmt.Println(output.Red("[-]"), "AI setup:", err)
			os.Exit(1)
		}
	}

	// Continuous monitoring mode: run the scan on an interval, diff and alert.
	if cfg.MonitorInterval > 0 {
		runMonitor(ctx, cfg)
		return
	}

	// Set up JS cache for --save-state so JS file content is available
	// for later god-eye analyze replays.
	if cfg.SaveState != "" {
		cacheDir := cfg.SaveState + ".js-cache"
		if jsCache, err := scanner.NewJSCacheManager(cacheDir); err != nil {
			fmt.Fprintf(os.Stderr, "%s js-cache: %v\n", output.Yellow("⚠"), err)
		} else {
			scanner.DefaultCache = jsCache
			defer func() {
				jsCache.Close()
				scanner.CacheClosed = true
			}()
		}
	}

	p, err := pipeline.New(&cfg, pipeline.Options{})
	if err != nil {
		fmt.Println(output.Red("[-]"), err)
		os.Exit(1)
	}

	var live *tui.LivePrinter
	if cfg.Live {
		live = tui.NewLivePrinter(p.Bus(), cfg.LiveVerbosity)
	}

	if err := p.Run(ctx); err != nil {
		if ctx.Err() == context.Canceled {
			if live != nil {
				live.Close()
			}
			os.Exit(130)
		}
		fmt.Println(output.Red("[!]"), "pipeline error:", err)
		os.Exit(1)
	}

	if live != nil {
		live.Close()
	}

	// Save scan state if requested
	if cfg.SaveState != "" {
		if err := scan.SaveScanState(cfg.SaveState, p.Store(), ctx); err != nil {
			fmt.Fprintf(os.Stderr, "%s save-state: %v\n", output.Yellow("⚠"), err)
		}
	}

	// Close JS cache if we opened one
	scanner.CacheClosed = true
}

// runMonitor implements the asm-continuous mode: a single pipeline.Run
// wrapped in scheduler.Scheduler that ticks at MonitorInterval, diffs
// against the previous snapshot, and alerts on meaningful changes.
func runMonitor(ctx context.Context, cfg config.Config) {
	scan := func(scanCtx context.Context) ([]*store.Host, error) {
		p, err := pipeline.New(&cfg, pipeline.Options{})
		if err != nil {
			return nil, err
		}
		if err := p.Run(scanCtx); err != nil {
			return nil, err
		}
		return p.Store().All(scanCtx), nil
	}

	s := scheduler.New(cfg.Domain, cfg.MonitorInterval, scan)
	s.AddAlerter(scheduler.StdoutAlerter{})
	if cfg.MonitorWebhook != "" {
		s.AddAlerter(scheduler.NewWebhookAlerter(cfg.MonitorWebhook))
	}

	fmt.Printf("%s Monitoring %s every %s — Ctrl-C to stop\n",
		output.BoldGreen("▣"), output.BoldCyan(cfg.Domain), cfg.MonitorInterval)

	if err := s.Start(ctx); err != nil && !errorIs(err, context.Canceled) {
		fmt.Println(output.Red("[!]"), "monitor error:", err)
		os.Exit(1)
	}
}

// runWizard starts the interactive setup, then folds the user's choices
// back into cfg. Forces pipeline mode (wizard is v2-only by design).
func runWizard(cfg *config.Config) error {
	choice, err := wizard.Run(context.Background(), wizard.Options{
		In:        os.Stdin,
		Out:       os.Stdout,
		OllamaURL: cfg.AIUrl,
	})
	if err != nil {
		return err
	}

	cfg.Domain = validator.SanitizeDomain(choice.Target)
	cfg.UsePipeline = true
	cfg.Live = choice.Live
	cfg.LiveVerbosity = choice.LiveVerbosity
	cfg.Output = choice.Output
	if choice.Format != "" {
		cfg.Format = choice.Format
	}

	// Scan profile name threads through --profile application (later).
	if choice.ScanProfile != "" {
		cfg.Profile = choice.ScanProfile
	}

	// ASM-continuous interval translates into a duration flag.
	if choice.MonitorInterval != "" {
		d, parseErr := time.ParseDuration(choice.MonitorInterval)
		if parseErr != nil {
			return fmt.Errorf("invalid interval %q: %w", choice.MonitorInterval, parseErr)
		}
		cfg.MonitorInterval = d
	}

	// AI tier.
	if choice.AIProfile != "" {
		cfg.EnableAI = true
		cfg.AIProfile = choice.AIProfile
		cfg.AIVerbose = choice.AIVerbose
		cfg.AutoPullModels = choice.AIAutoPull
	} else {
		cfg.EnableAI = false
	}

	return nil
}

// ensureAIModels checks the Ollama server and downloads any missing models.
// Prints progress when --ai-verbose is on. Fails open on unreachable
// Ollama — the AI module itself will no-op gracefully.
func ensureAIModels(ctx context.Context, cfg *config.Config) error {
	e := ai.NewModelEnsurer(cfg.AIUrl)
	e.Verbose = cfg.AIVerbose || cfg.Verbose
	e.Writer = os.Stderr

	if err := e.Reachable(ctx); err != nil {
		if !cfg.Silent {
			fmt.Println(output.Yellow("⚠  "), err.Error())
			fmt.Println(output.Dim("   AI modules will no-op for this run. Start `ollama serve` to enable."))
		}
		return nil
	}

	models := []string{}
	if cfg.AIFastModel != "" {
		models = append(models, cfg.AIFastModel)
	}
	if cfg.AIDeepModel != "" && cfg.AIDeepModel != cfg.AIFastModel {
		models = append(models, cfg.AIDeepModel)
	}
	if len(models) == 0 {
		return nil
	}

	if !cfg.Silent {
		fmt.Printf("%s Checking Ollama models: %s\n",
			output.BoldCyan("⚙"), output.Dim(fmt.Sprintf("%v", models)))
	}
	if err := e.EnsureAll(ctx, models); err != nil {
		return err
	}
	if !cfg.Silent {
		fmt.Printf("%s Models ready\n", output.Green("✓"))
	}
	return nil
}

// errorIs is a thin wrapper for errors.Is that only pulls errors into
// main when needed.
func errorIs(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
