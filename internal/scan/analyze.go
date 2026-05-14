package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"god-eye/internal/ai"
	"god-eye/internal/config"
	"god-eye/internal/scanner"
	"god-eye/internal/store"
)

// AnalyzeConfig holds parameters for the AI replay command.
type AnalyzeConfig struct {
	StatePath  string
	DeepModel  string
	FastModel  string
	Cascade    bool
	AIVerbose  bool
	AutoPull   bool
	AIURL      string
	Timeout    int
	OutputFile string
	JSONOutput bool
	Compare    bool

	// Subset filters
	JSOnly   bool
	CVEOnly  bool

	// Multiple model configs for comparison
	ModelConfigs []ModelConfig
}

// ModelConfig is a single model configuration for replay.
type ModelConfig struct {
	FastModel string
	DeepModel string
	Cascade   bool
}

// RunAnalyze loads a saved scan state and runs AI analysis against it.
// Returns the populated store for downstream output/reporting.
func RunAnalyze(ctx context.Context, cfg AnalyzeConfig) (*store.MemoryStore, error) {
	// 1. Load snapshot
	data, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}
	var snap store.StoreSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("parsing state file: %w", err)
	}

	// 2. Restore into MemoryStore
	st := store.NewMemoryStore()
	if err := snap.Restore(st); err != nil {
		return nil, fmt.Errorf("restoring scan state: %w", err)
	}

	// 3. Set up JS content provider (read from cache if available)
	var jsCache *scanner.JSCacheManager
	jsCachePath := cfg.StatePath + ".js-cache"
	if info, err := os.Stat(jsCachePath); err == nil && info.IsDir() {
		jsCache, err = scanner.NewJSCacheManager(jsCachePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠ Warning: could not open JS cache: %v\n", err)
		}
	}

	jsContentProvider := func(url string) ([]byte, error) {
		if jsCache == nil {
			return nil, nil
		}
		return jsCache.Read(url)
	}

	// 4. Determine model configurations
	configs := cfg.ModelConfigs
	if len(configs) == 0 {
		cfg := defaultModelConfig(&cfg)
		configs = []ModelConfig{cfg}
	}

	// 5. Run replay for each model config
	results := make([]ModelRunResult, 0, len(configs))
	for _, mc := range configs {
		// Clone the store for each run (so results don't overlap)
		runStore := store.NewMemoryStore()
		snap.Restore(runStore)

		client := ai.NewOllamaClient(
			cfg.AIURL,
			mc.FastModel,
			mc.DeepModel,
			mc.Cascade,
		)
		client.Verbose = cfg.AIVerbose
		if cfg.Timeout > 0 {
			client.Timeout = time.Duration(cfg.Timeout) * time.Second
		}

		if !client.IsAvailable() {
			fmt.Fprintf(os.Stderr, "  ⚠ Ollama not available at %s\n", cfg.AIURL)
			continue
		}

		replayCfg := ai.DefaultReplayConfig()
		replayCfg.JSContentProvider = jsContentProvider
		if cfg.JSOnly {
			replayCfg.RunCVEs = false
			replayCfg.RunHTTP = false
			replayCfg.RunSecrets = false
			replayCfg.RunAnomaly = false
			replayCfg.RunReport = false
		}
		if cfg.CVEOnly {
			replayCfg.RunHTTP = false
			replayCfg.RunSecrets = false
			replayCfg.RunJS = false
			replayCfg.RunAnomaly = false
			replayCfg.RunReport = false
		}

		fmt.Fprintf(os.Stderr, "  AI analysis: fast=%s deep=%s cascade=%v\n",
			mc.FastModel, mc.DeepModel, mc.Cascade)
		start := time.Now()
		stats, err := ai.Replay(ctx, client, runStore, replayCfg)
		duration := time.Since(start)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠ AI replay error: %v\n", err)
		}

		result := ModelRunResult{
			ModelLabel:  modelLabel(mc),
			Store:       runStore,
			Stats:       stats,
			Duration:    duration,
		}
		results = append(results, result)

		if !cfg.Compare {
			// Single run: return immediately
			st = runStore
			break
		}
	}

	// 6. Handle comparison vs single mode
	if cfg.Compare && len(results) > 1 {
		printComparison(results)
		// Return the first result's store for output
		st = results[0].Store
	} else if len(results) > 0 {
		st = results[0].Store
	}

	// 7. Close JS cache
	if jsCache != nil {
		jsCache.Close()
	}

	return st, nil
}

// ModelRunResult holds the result of a single model replay run.
type ModelRunResult struct {
	ModelLabel string
	Store      *store.MemoryStore
	Stats      *ai.ReplayStats
	Duration   time.Duration
}

// defaultModelConfig converts AnalyzeConfig CLI flags to a ModelConfig.
func defaultModelConfig(cfg *AnalyzeConfig) ModelConfig {
	return ModelConfig{
		FastModel: cfg.FastModel,
		DeepModel: cfg.DeepModel,
		Cascade:   cfg.Cascade,
	}
}

func modelLabel(mc ModelConfig) string {
	if mc.FastModel != "" && mc.DeepModel != "" && mc.Cascade {
		return fmt.Sprintf("%s→%s", mc.FastModel, mc.DeepModel)
	}
	return mc.DeepModel
}

func printComparison(results []ModelRunResult) {
	fmt.Println()
	fmt.Println("=== AI Model Comparison ===")
	
	// Header
	fmt.Printf("%-30s %8s %10s %12s %12s %10s\n",
		"Model", "CVEs", "HTTP Anom.", "Secrets", "JS Files", "Duration")
	fmt.Println(strings.Repeat("-", 85))
	
	for _, r := range results {
		fmt.Printf("%-30s %8d %10d %12d %12d %10s\n",
			r.ModelLabel,
			r.Stats.CVEs,
			r.Stats.HTTPFindings,
			r.Stats.SecretsValidated,
			r.Stats.JSAnalyzed+r.Stats.JSIndexed,
			r.Duration.Round(time.Second),
		)
	}
	fmt.Println()
}

// SaveScanState persists the pipeline store to a JSON state file and
// caches JS file contents alongside.
func SaveScanState(statePath string, st store.Store, ctx context.Context) error {
	memStore, ok := st.(*store.MemoryStore)
	if !ok {
		return fmt.Errorf("store is not a MemoryStore (type %T)", st)
	}

	jsCachePath := statePath + ".js-cache"
	snap, err := store.SnapshotFromStore(memStore, ctx, jsCachePath)
	if err != nil {
		return fmt.Errorf("building snapshot: %w", err)
	}

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling state: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(statePath), 0755); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}

	if err := os.WriteFile(statePath, data, 0644); err != nil {
		return fmt.Errorf("writing state: %w", err)
	}

	fmt.Fprintf(os.Stderr, "  ✓ Scan state saved to %s (%d KB)\n", statePath, len(data)/1024)
	return nil
}

// formatJSCachePath derives the JS cache path from a state file path.
func formatJSCachePath(statePath string) string {
	return statePath + ".js-cache"
}

// BuildOutputConfig creates an output config for the analyze command.
func BuildOutputConfig(cfg AnalyzeConfig) config.Config {
	return config.Config{
		Output:     cfg.OutputFile,
		JsonOutput: cfg.JSONOutput,
		Format: func() string {
			if cfg.JSONOutput {
				return "json"
			}
			return "txt"
		}(),
	}
}
