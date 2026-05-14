package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestSnapshotRoundTrip_Empty(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	snap, err := SnapshotFromStore(s, ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Hosts) != 0 {
		t.Errorf("expected 0 hosts, got %d", len(snap.Hosts))
	}

	restored := NewMemoryStore()
	if err := snap.Restore(restored); err != nil {
		t.Fatal(err)
	}
	if restored.Count(ctx) != 0 {
		t.Errorf("restored count = %d, want 0", restored.Count(ctx))
	}
}

func TestSnapshotRoundTrip_FullHost(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	now := time.Now().Round(time.Second)

	err := s.Upsert(ctx, "www.example.com", func(h *Host) {
		h.IPs = []string{"1.2.3.4", "5.6.7.8"}
		h.CNAME = "origin.example.com"
		h.PTR = "ptr.example.com"
		h.ASN = "AS12345"
		h.Org = "Example Corp"
		h.Country = "US"
		h.City = "San Francisco"
		h.URL = "https://www.example.com"
		h.StatusCode = 200
		h.ContentLength = 12345
		h.Title = "Example Website"
		h.Server = "nginx/1.24.0"
		h.Technologies = []string{"nginx", "PHP", "jQuery"}
		h.Headers = map[string]string{"Server": "nginx/1.24.0", "X-Frame-Options": "DENY"}
		h.ResponseMs = 42
		h.TLSVersion = "TLS 1.3"
		h.TLSIssuer = "Let's Encrypt"
		h.TLSExpiry = now.Add(90 * 24 * time.Hour)
		h.TLSSelfSigned = false
		h.TLSAltNames = []string{"www.example.com", "example.com"}
		h.TLSFingerprint = &TLSFingerprint{
			Vendor: "Cloudflare", Product: "CDN", Version: "1.0",
			ApplianceKind: "cdn", InternalHosts: []string{"internal.example.com"},
		}
		h.CloudProvider = "Cloudflare"
		h.WAF = "Cloudflare WAF"
		h.Ports = []int{80, 443}
		h.Vulnerabilities = []Vulnerability{
			{ID: "VULN-1", Title: "XSS", Severity: "high", CVEs: []string{"CVE-2024-0001"}, FoundAt: now},
		}
		h.Secrets = []Secret{
			{Kind: "API Key", Match: "sk_live_abc123", Severity: "critical", FoundAt: now},
		}
		h.CVEs = []CVE{
			{ID: "CVE-2024-0001", Technology: "nginx", Version: "1.24.0", Severity: "high", FoundAt: now},
		}
		h.AIFindings = []AIFinding{
			{Agent: "secret-validator", Model: "qwen3:1.7b", Severity: "high", Title: "Secret found", FoundAt: now},
		}
		h.Takeover = &Takeover{
			Service: "AWS S3", CNAME: "bucket.s3.amazonaws.com",
			Evidence: "404 NoSuchBucket", Confirmed: true, FoundAt: now,
		}
		h.DiscoveredVia = []string{"passive:crt.sh", "brute"}
		h.FirstSeen = now
		h.LastUpdated = now
		h.JSFiles = []JSEntry{
			{URL: "https://www.example.com/app.js", CacheDir: "www.example.com", Filename: "a1b2c3.js", Size: 12345},
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	snap, err := SnapshotFromStore(s, ctx, "/tmp/test-cache")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Version != "1.0" {
		t.Errorf("Version = %q", snap.Version)
	}
	if snap.JSCachePath != "/tmp/test-cache" {
		t.Errorf("JSCachePath = %q", snap.JSCachePath)
	}
	if len(snap.Hosts) != 1 {
		t.Fatalf("expected 1 host, got %d", len(snap.Hosts))
	}

	restored := NewMemoryStore()
	if err := snap.Restore(restored); err != nil {
		t.Fatal(err)
	}

	orig, _ := s.Get(ctx, "www.example.com")
	got, ok := restored.Get(ctx, "www.example.com")
	if !ok {
		t.Fatal("restored host not found")
	}

	assertEq(t, "Subdomain", got.Subdomain, orig.Subdomain)
	assertEq(t, "CNAME", got.CNAME, orig.CNAME)
	assertEq(t, "ASN", got.ASN, orig.ASN)
	assertEq(t, "Org", got.Org, orig.Org)
	assertEq(t, "Country", got.Country, orig.Country)
	assertEq(t, "City", got.City, orig.City)
	assertEq(t, "StatusCode", got.StatusCode, orig.StatusCode)
	assertEq(t, "Title", got.Title, orig.Title)
	assertEq(t, "Server", got.Server, orig.Server)
	assertDeep(t, "IPs", got.IPs, orig.IPs)
	assertDeep(t, "Technologies", got.Technologies, orig.Technologies)
	assertDeep(t, "Ports", got.Ports, orig.Ports)
	assertDeep(t, "DiscoveredVia", got.DiscoveredVia, orig.DiscoveredVia)
	if got.ResponseMs != orig.ResponseMs {
		t.Errorf("ResponseMs = %d, want %d", got.ResponseMs, orig.ResponseMs)
	}
	if got.ContentLength != orig.ContentLength {
		t.Errorf("ContentLength = %d, want %d", got.ContentLength, orig.ContentLength)
	}

	if got.TLSFingerprint == nil {
		t.Fatal("TLSFingerprint is nil")
	}
	if got.TLSFingerprint.Vendor != orig.TLSFingerprint.Vendor {
		t.Errorf("TLSFingerprint.Vendor = %q, want %q", got.TLSFingerprint.Vendor, orig.TLSFingerprint.Vendor)
	}

	if got.Takeover == nil {
		t.Fatal("Takeover is nil")
	}
	if got.Takeover.Service != orig.Takeover.Service {
		t.Errorf("Takeover.Service = %q", got.Takeover.Service)
	}
	if got.Takeover.Confirmed != orig.Takeover.Confirmed {
		t.Errorf("Takeover.Confirmed = %v", got.Takeover.Confirmed)
	}

	assertLen(t, "Vulnerabilities", got.Vulnerabilities, 1)
	assertLen(t, "Secrets", got.Secrets, 1)
	assertLen(t, "CVEs", got.CVEs, 1)
	assertLen(t, "AIFindings", got.AIFindings, 1)
	assertLen(t, "JSFiles", got.JSFiles, 1)
}

func TestSnapshot_TargetExtraction(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	s.Upsert(ctx, "www.example.com", func(h *Host) { h.IPs = []string{"1.1.1.1"} })
	s.Upsert(ctx, "api.example.com", func(h *Host) { h.IPs = []string{"2.2.2.2"} })

	snap, err := SnapshotFromStore(s, ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Target != "example.com" {
		t.Errorf("Target = %q, want %q", snap.Target, "example.com")
	}
}

func TestRestore_ClearsExistingHosts(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	s.Upsert(ctx, "keep.example.com", func(h *Host) { h.IPs = []string{"1.1.1.1"} })
	s.Upsert(ctx, "remove.example.com", func(h *Host) { h.IPs = []string{"2.2.2.2"} })

	snap, err := SnapshotFromStore(s, ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	delete(snap.Hosts, "remove.example.com")

	restored := NewMemoryStore()
	restored.Upsert(ctx, "orphan.example.com", func(h *Host) { h.IPs = []string{"3.3.3.3"} })
	if err := snap.Restore(restored); err != nil {
		t.Fatal(err)
	}
	if restored.Count(ctx) != 1 {
		t.Errorf("count = %d, want 1", restored.Count(ctx))
	}
	if _, ok := restored.Get(ctx, "keep.example.com"); !ok {
		t.Error("keep.example.com not found after restore")
	}
	if _, ok := restored.Get(ctx, "orphan.example.com"); ok {
		t.Error("orphan.example.com should have been cleared")
	}
}

func TestSnapshot_WithNilHosts(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	s.Upsert(ctx, "valid.example.com", func(h *Host) { h.IPs = []string{"1.1.1.1"} })
	// Add nil to the internal map to simulate edge case
	s.mu.Lock()
	s.hosts["nilhost.example.com"] = nil
	s.mu.Unlock()

	snap, err := SnapshotFromStore(s, ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Hosts["nilhost.example.com"]; ok {
		t.Error("nil host should not appear in snapshot")
	}
	if _, ok := snap.Hosts["valid.example.com"]; !ok {
		t.Error("valid host should appear in snapshot")
	}
}

func BenchmarkSnapshotRoundTrip(b *testing.B) {
	s := NewMemoryStore()
	ctx := context.Background()

	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("h%d.example.com", i)
		s.Upsert(ctx, name, func(h *Host) {
			h.IPs = []string{"1.2.3.4"}
			h.Technologies = []string{"nginx", "PHP"}
			h.StatusCode = 200
		})
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap, _ := SnapshotFromStore(s, ctx, "")
		restored := NewMemoryStore()
		snap.Restore(restored)
	}
}

// --- Helpers ---

func assertEq(t *testing.T, name string, got, want interface{}) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func assertDeep(t *testing.T, name string, got, want interface{}) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func assertLen(t *testing.T, name string, slice interface{}, want int) {
	t.Helper()
	v := reflect.ValueOf(slice)
	if v.Len() != want {
		t.Errorf("%s len = %d, want %d", name, v.Len(), want)
	}
}
