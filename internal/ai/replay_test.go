package ai

import (
	"context"
	"sync"
	"testing"

	"god-eye/internal/store"
)

// --- Helper function tests (pure logic, no mocking needed) ---

func TestParseTech2(t *testing.T) {
	tests := []struct {
		input   string
		wantName string
		wantVer  string
	}{
		{"nginx 1.24", "nginx", "1.24"},
		{"nginx/1.24.0", "nginx", "1.24.0"},
		{"Apache 2.4.57", "Apache", "2.4.57"},
		{"PHP 8.2", "PHP", "8.2"},
		{"cloudflare", "cloudflare", ""},
		{"  nginx  1.24  ", "nginx", "1.24"},
		{"unknown", "unknown", ""},
		{"v8 12.3.45", "v8", "12.3.45"},
		{"OpenSSH 9.0", "OpenSSH", "9.0"},       // space separator
		{"nginx:1.24", "nginx", "1.24"},          // colon separator
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			gotName, gotVer := parseTech2(tt.input)
			if gotName != tt.wantName {
				t.Errorf("parseTech2(%q) name = %q, want %q", tt.input, gotName, tt.wantName)
			}
			if gotVer != tt.wantVer {
				t.Errorf("parseTech2(%q) version = %q, want %q", tt.input, gotVer, tt.wantVer)
			}
		})
	}
}

func TestSkipCVE(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    bool
	}{
		{"nginx", "1.24", false},
		{"cloudflare", "1.0", false},
		{"http", "", true},
		{"https", "", true},
		{"tcp", "", true},
		{"udp", "", true},
		{"unknown", "", true},
		{"generic", "", true},
		{"server", "", true},
		{"HTTP", "", true},      // case-insensitive
		{"HTTPS", "", true},     // case-insensitive
		{"Server", "", true},    // case-insensitive
		{"", "", true},          // empty name
		{"nginx", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.version, func(t *testing.T) {
			got := skipCVE(tt.name, tt.version)
			if got != tt.want {
				t.Errorf("skipCVE(%q, %q) = %v, want %v", tt.name, tt.version, got, tt.want)
			}
		})
	}
}

func TestInterestingStatus(t *testing.T) {
	tests := []struct {
		code int
		want bool
	}{
		{200, false},  // normal
		{301, false},  // redirect
		{302, false},
		{400, false},  // common client errors — excluded
		{401, false},
		{403, false},
		{404, false},
		{405, true},   // method not allowed — interesting
		{418, true},   // teapot — unusual
		{429, true},   // rate limited
		{500, true},   // server errors
		{502, true},
		{503, true},
		{504, true},
		{0, false},    // unscanned
		{999, true},   // non-standard
	}
	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			got := interestingStatus(tt.code)
			if got != tt.want {
				t.Errorf("interestingStatus(%d) = %v, want %v", tt.code, got, tt.want)
			}
		})
	}
}

func TestStrTrunc(t *testing.T) {
	tests := []struct {
		input string
		n     int
		want  string
	}{
		{"hello", 5, "hello"},
		{"hello world", 5, "hello"},
		{"", 5, ""},
		{"abc", 0, ""},
		{"a", 1, "a"},
		{"abcdef", 10, "abcdef"}, // shorter than limit
	}
	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			got := strTrunc(tt.input, tt.n)
			if got != tt.want {
				t.Errorf("strTrunc(%q, %d) = %q, want %q", tt.input, tt.n, got, tt.want)
			}
		})
	}
}

func TestBuildSummary(t *testing.T) {
	tests := []struct {
		name  string
		hosts []*store.Host
		check func(t *testing.T, summary string)
	}{
		{
			name:  "empty hosts",
			hosts: []*store.Host{},
			check: func(t *testing.T, s string) {
				if s != "" {
					t.Errorf("expected empty summary, got %q", s)
				}
			},
		},
		{
			name: "nil hosts",
			hosts: []*store.Host{nil},
			check: func(t *testing.T, s string) {
				if s != "" {
					t.Errorf("expected empty summary for nil hosts, got %q", s)
				}
			},
		},
		{
			name: "host with all fields",
			hosts: []*store.Host{
				{
					Subdomain:    "www.example.com",
					IPs:         []string{"1.2.3.4"},
					Technologies: []string{"nginx 1.24", "PHP 8.2"},
					StatusCode:  200,
					CVEs:        []store.CVE{{ID: "CVE-2024-1234"}},
					Secrets:     []store.Secret{{Kind: "API Key"}},
				},
			},
			check: func(t *testing.T, s string) {
				if s == "" {
					t.Fatal("expected non-empty summary")
				}
			if !contains(s, "www.example.com") {
					t.Errorf("summary missing hostname: %s", s)
				}
				if !contains(s, "nginx") {
					t.Errorf("summary missing tech: %s", s)
				}
				if !contains(s, "CVE-2024-1234") {
					t.Errorf("summary missing CVE: %s", s)
				}
				if !contains(s, "Secrets: 1") {
					t.Errorf("summary missing secret count: %s", s)
				}
			},
		},
		{
			name: "minimal host — no optional fields",
			hosts: []*store.Host{
				{Subdomain: "minimal.example.com"},
			},
			check: func(t *testing.T, s string) {
				if !contains(s, "minimal.example.com") {
					t.Errorf("summary missing hostname: %s", s)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildSummary(tt.hosts)
			tt.check(t, got)
		})
	}
}

// --- ReplayDedup tests ---

func TestReplayDedup(t *testing.T) {
	d := &replayDedup{m: make(map[string]struct{})}

	// First call should return true (first seen)
	if !d.firstSeen("key1") {
		t.Error("expected firstSeen('key1') to return true")
	}
	// Second call should return false (already seen)
	if d.firstSeen("key1") {
		t.Error("expected firstSeen('key1') on repeat to return false")
	}
	// Different key should return true
	if !d.firstSeen("key2") {
		t.Error("expected firstSeen('key2') to return true")
	}
}

func TestReplayDedup_Concurrent(t *testing.T) {
	d := &replayDedup{m: make(map[string]struct{})}
	var wg sync.WaitGroup

	// 10 goroutines hammering the same key
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.firstSeen("shared")
		}()
	}
	wg.Wait()

	// After all goroutines, exactly one should have won firstSeen
	// But firstSeen doesn't return count, so we just verify no panic
	// and that the key exists
	if !d.firstSeen("newkey") {
		t.Error("expected firstSeen('newkey') to work after concurrent access")
	}
}

// --- Integration-style: ReplayConfig validation ---

func TestDefaultReplayConfig(t *testing.T) {
	cfg := DefaultReplayConfig()
	if !cfg.RunCVEs {
		t.Error("expected RunCVEs to be true by default")
	}
	if !cfg.RunHTTP {
		t.Error("expected RunHTTP to be true by default")
	}
	if !cfg.RunSecrets {
		t.Error("expected RunSecrets to be true by default")
	}
	if !cfg.RunJS {
		t.Error("expected RunJS to be true by default")
	}
	if !cfg.RunAnomaly {
		t.Error("expected RunAnomaly to be true by default")
	}
	if !cfg.RunReport {
		t.Error("expected RunReport to be true by default")
	}
}

func TestReplay_EmptyStore(t *testing.T) {
	// Replay with nil client on empty store should return immediately
	// with empty stats (no panic, no error)
	st := store.NewMemoryStore()
	ctx := context.Background()

	stats, err := Replay(ctx, nil, st, DefaultReplayConfig())
	if err != nil {
		t.Fatalf("Replay with nil client: %v", err)
	}
	if stats == nil {
		t.Fatal("expected non-nil stats")
	}
	if stats.CVEs != 0 || stats.HTTPFindings != 0 {
		t.Errorf("expected zero findings on empty store, got %+v", stats)
	}
}

func TestReplay_AllDisabled(t *testing.T) {
	st := store.NewMemoryStore()
	ctx := context.Background()
	cfg := ReplayConfig{} // all fields default to false

	stats, err := Replay(ctx, nil, st, cfg)
	if err != nil {
		t.Fatalf("Replay with all-disabled config: %v", err)
	}
	if stats == nil {
		t.Fatal("expected non-nil stats")
	}
}
