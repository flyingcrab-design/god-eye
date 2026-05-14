package ai

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"god-eye/internal/store"
)

// ReplayConfig controls which AI analyses to run during replay.
type ReplayConfig struct {
	RunCVEs    bool
	RunHTTP    bool
	RunSecrets bool
	RunJS      bool
	RunAnomaly bool
	RunReport  bool

	// JSContentProvider is called during JS replay to fetch cached content.
	// Returns nil if no cache is available (falls back to URL-only mode).
	JSContentProvider func(url string) ([]byte, error)
}

// DefaultReplayConfig returns a config that runs all analyses.
func DefaultReplayConfig() ReplayConfig {
	return ReplayConfig{
		RunCVEs:    true,
		RunHTTP:    true,
		RunSecrets: true,
		RunJS:      true,
		RunAnomaly: true,
		RunReport:  true,
	}
}

// Replay runs the AI analysis suite against the provided store, using the
// given OllamaClient. Results are written back into the store.
//
// The order matches the live AI module's execution priority:
//  1. CVE correlation (tech -> CVEMatch)
//  2. HTTP response analysis (interesting status codes -> AnalyzeHTTPResponse)
//  3. Secret validation (regex-found secrets -> FilterSecrets)
//  4. JS file analysis (cached content -> AnalyzeJavaScript)
//  5. Cross-host anomaly detection (DetectAnomalies)
//  6. Executive summary report (GenerateReport)
func Replay(ctx context.Context, client *OllamaClient, st store.Store, cfg ReplayConfig) (*ReplayStats, error) {
	hosts := st.All(ctx)
	if len(hosts) == 0 {
		return &ReplayStats{}, nil
	}

	stats := &ReplayStats{}
	cache := &replayDedup{m: make(map[string]struct{})}

	// 1. CVE correlation
	if cfg.RunCVEs && client != nil {
		for _, h := range hosts {
			if h == nil || ctx.Err() != nil {
				continue
			}
			for _, tech := range h.Technologies {
				name, version := parseTech2(tech)
				if skipCVE(name, version) {
					continue
				}
				key := "cve:" + name + "|" + version
				if !cache.firstSeen(key) {
					continue
				}
				cveResult, err := client.CVEMatch(name, version)
				if err != nil || cveResult == "" {
					continue
				}
				now := time.Now()
				cve := store.CVE{
					ID: cveResult, Technology: name, Version: version,
					Severity: "high", Description: cveResult, FoundAt: now,
				}
				_ = st.Upsert(ctx, h.Subdomain, func(host *store.Host) {
					host.CVEs = append(host.CVEs, cve)
				})
				stats.CVEs++
				client.logVerbose("replay CVE: %s %s -> %s", name, version, strTrunc(cveResult, 80))
			}
		}
	}

	// 2. HTTP response analysis
	if cfg.RunHTTP && client != nil {
		for _, h := range hosts {
			if h == nil || h.StatusCode == 0 || ctx.Err() != nil {
				continue
			}
			if !interestingStatus(h.StatusCode) {
				continue
			}
			key := fmt.Sprintf("http:%s:%d:%s", h.Subdomain, h.StatusCode, strTrunc(h.Title, 32))
			if !cache.firstSeen(key) {
				continue
			}
			headerLines := []string{}
			if h.Server != "" {
				headerLines = append(headerLines, "Server: "+h.Server)
			}
			for k, v := range h.Headers {
				headerLines = append(headerLines, k+": "+v)
			}
			result, err := client.AnalyzeHTTPResponse(h.Subdomain, h.StatusCode, headerLines, h.Title)
			if err != nil || result == nil || len(result.Findings) == 0 {
				continue
			}
			now := time.Now()
			for _, f := range result.Findings {
				af := store.AIFinding{
					Agent: "http-analyzer", Model: client.DeepModel,
					Severity: result.Severity, Title: "Suspicious HTTP response",
					Description: f,
					Evidence:    fmt.Sprintf("status=%d title=%q", h.StatusCode, h.Title),
					FoundAt:     now,
				}
				_ = st.Upsert(ctx, h.Subdomain, func(host *store.Host) {
					host.AIFindings = append(host.AIFindings, af)
				})
				stats.HTTPFindings++
			}
		}
	}

	// 3. Secret validation
	if cfg.RunSecrets && client != nil {
		for _, h := range hosts {
			if h == nil || len(h.Secrets) == 0 || ctx.Err() != nil {
				continue
			}
			var secretMatches []string
			var secretIndices []int
			for i, s := range h.Secrets {
				key := "secret:" + strTrunc(s.Match+"|"+s.Location, 64)
				if cache.firstSeen(key) {
					secretMatches = append(secretMatches, s.Match)
					secretIndices = append(secretIndices, i)
				}
			}
			if len(secretMatches) == 0 {
				continue
			}
			validated, err := client.FilterSecrets(secretMatches)
			if err != nil || len(validated) == 0 {
				continue
			}
			validatedSet := make(map[string]bool, len(validated))
			for _, v := range validated {
				validatedSet[v] = true
			}
			now := time.Now()
			for _, idx := range secretIndices {
				if validatedSet[h.Secrets[idx].Match] {
					_ = st.Upsert(ctx, h.Subdomain, func(host *store.Host) {
						if idx < len(host.Secrets) {
							host.Secrets[idx].Validated = true
						}
						host.AIFindings = append(host.AIFindings, store.AIFinding{
							Agent: "secret-validator", Model: client.FastModel,
							Severity: "high",
							Title:    "Secret likely valid (AI-confirmed)",
							Description: fmt.Sprintf("FilterSecrets confirmed '%s' is a real secret", h.Secrets[idx].Kind),
							Evidence: fmt.Sprintf("%s @ %s", h.Secrets[idx].Kind, h.Secrets[idx].Location),
							FoundAt:  now,
						})
					})
					stats.SecretsValidated++
				}
			}
		}
	}

	// 4. JS file analysis
	if cfg.RunJS && client != nil {
		jsContent := cfg.JSContentProvider
		for _, h := range hosts {
			if h == nil || len(h.JSFiles) == 0 || ctx.Err() != nil {
				continue
			}
			for _, entry := range h.JSFiles {
				key := "js:" + entry.URL
				if !cache.firstSeen(key) {
					continue
				}
				var code string
				if jsContent != nil {
					data, err := jsContent(entry.URL)
					if err == nil && len(data) > 0 {
						code = string(data)
					}
				}
				if code == "" {
					_ = st.Upsert(ctx, h.Subdomain, func(host *store.Host) {
						host.AIFindings = append(host.AIFindings, store.AIFinding{
							Agent: "js-indexer", Model: client.FastModel,
							Severity: "info",
							Title:    "JavaScript file indexed for secret review",
							Evidence: entry.URL,
							FoundAt:  time.Now(),
						})
					})
					stats.JSIndexed++
					continue
				}
				result, err := client.AnalyzeJavaScript(code)
				if err != nil || result == nil {
					continue
				}
				now := time.Now()
				_ = st.Upsert(ctx, h.Subdomain, func(host *store.Host) {
					for _, f := range result.Findings {
						host.AIFindings = append(host.AIFindings, store.AIFinding{
							Agent: "js-analyzer", Model: client.DeepModel,
							Severity: result.Severity, Title: "JavaScript analysis",
							Description: f, Evidence: entry.URL, FoundAt: now,
						})
						stats.JSAnalyzed++
					}
				})
			}
		}
	}

	// 5. Cross-host anomaly detection
	if cfg.RunAnomaly && client != nil {
		totalFindings := 0
		for _, h := range hosts {
			totalFindings += len(h.Vulnerabilities) + len(h.Secrets) + len(h.CVEs) + len(h.AIFindings)
		}
		if totalFindings >= 3 || len(hosts) >= 5 {
			summary := buildSummary(hosts)
			key := "anomaly:" + strTrunc(summary, 64)
			if cache.firstSeen(key) {
				result, err := client.DetectAnomalies(summary)
				if err == nil && result != nil {
					now := time.Now()
					for _, f := range result.Findings {
						_ = st.Upsert(ctx, hosts[0].Subdomain, func(host *store.Host) {
							host.AIFindings = append(host.AIFindings, store.AIFinding{
								Agent: "anomaly-detector", Model: client.DeepModel,
								Severity: result.Severity, Title: "Cross-subdomain anomaly",
								Description: f, FoundAt: now,
							})
						})
						stats.Anomalies++
					}
				}
			}
		}
	}

	// 6. Executive report
	if cfg.RunReport && client != nil {
		summary := buildSummary(hosts)
		totalFindings := 0
		for _, h := range hosts {
			totalFindings += len(h.Vulnerabilities) + len(h.Secrets) + len(h.CVEs) + len(h.AIFindings)
		}
		statsMap := map[string]int{
			"hosts":    len(hosts),
			"findings": totalFindings,
		}
		report, err := client.GenerateReport(summary, statsMap)
		if err == nil && report != "" {
			_ = st.Upsert(ctx, hosts[0].Subdomain, func(host *store.Host) {
				host.AIFindings = append(host.AIFindings, store.AIFinding{
					Agent: "report-writer", Model: client.DeepModel,
					Severity:    "info",
					Title:       "AI executive report",
					Description: report,
					FoundAt:     time.Now(),
				})
			})
			stats.Report = true
		}
	}

	return stats, nil
}

// ReplayStats collects counters from a replay run.
type ReplayStats struct {
	CVEs             int
	HTTPFindings     int
	SecretsValidated int
	JSIndexed        int
	JSAnalyzed       int
	Anomalies        int
	Report           bool
}

// --- Dedup cache ------------------------------------------------------------

type replayDedup struct {
	m  map[string]struct{}
	mu sync.Mutex
}

func (d *replayDedup) firstSeen(key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.m[key]; ok {
		return false
	}
	d.m[key] = struct{}{}
	return true
}

// --- Helpers ----------------------------------------------------------------

func interestingStatus(sc int) bool {
	if sc >= 500 {
		return true
	}
	if sc >= 400 && sc < 500 && sc != 404 && sc != 403 && sc != 401 && sc != 400 {
		return true
	}
	return false
}

func parseTech2(tech string) (name, version string) {
	tech = strings.TrimSpace(tech)
	if idx := strings.IndexAny(tech, " /:"); idx >= 0 {
		name = strings.TrimSpace(tech[:idx])
		rest := strings.TrimSpace(tech[idx+1:])
		if rest != "" && (rest[0] >= '0' && rest[0] <= '9' || rest[0] == 'v') {
			version = rest
		}
		return name, version
	}
	return tech, ""
}

func skipCVE(name, version string) bool {
	if name == "" {
		return true
	}
	generic := map[string]bool{
		"http": true, "https": true, "tcp": true, "udp": true,
		"unknown": true, "generic": true, "server": true,
	}
	return generic[strings.ToLower(name)]
}

func strTrunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// buildSummary constructs the scan summary string used by anomaly detection
// and report generation. Mirrors the live module's buildScanSummary.
func buildSummary(hosts []*store.Host) string {
	if len(hosts) == 0 {
		return ""
	}
	var b strings.Builder
	for _, h := range hosts {
		if h == nil {
			continue
		}
		b.WriteString(fmt.Sprintf("Host: %s\n", h.Subdomain))
		if len(h.IPs) > 0 {
			b.WriteString(fmt.Sprintf("  IPs: %s\n", strings.Join(h.IPs, ", ")))
		}
		if len(h.Technologies) > 0 {
			b.WriteString(fmt.Sprintf("  Tech: %s\n", strings.Join(h.Technologies, ", ")))
		}
		if h.StatusCode > 0 {
			b.WriteString(fmt.Sprintf("  HTTP: %d\n", h.StatusCode))
		}
		if len(h.CVEs) > 0 {
			cveIDs := make([]string, len(h.CVEs))
			for i, c := range h.CVEs {
				cveIDs[i] = c.ID
			}
			b.WriteString(fmt.Sprintf("  CVEs: %s\n", strings.Join(cveIDs, ", ")))
		}
		if len(h.Secrets) > 0 {
			b.WriteString(fmt.Sprintf("  Secrets: %d\n", len(h.Secrets)))
		}
	}
	return b.String()
}
