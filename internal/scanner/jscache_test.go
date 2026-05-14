package scanner

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestJSCacheRoundTrip verifies save → close → reopen → read cycle,
// which simulates the scan → replay boundary.
func TestJSCacheRoundTrip(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	content := []byte("console.log('hello');\n//# sourceMappingURL=map.js\n")
	_, size, err := cache.Save("https://example.com/app.js", "example.com", content)
	if err != nil {
		t.Fatal(err)
	}
	if size <= 0 {
		t.Errorf("expected size > 0, got %d", size)
	}
	if size != len(content) {
		t.Errorf("expected size %d, got %d", len(content), size)
	}
	if c := cache.Count(); c != 1 {
		t.Errorf("expected count 1, got %d", c)
	}

	// Close and reopen (simulates scan → replay boundary)
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}

	cache2, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if c := cache2.Count(); c != 1 {
		t.Errorf("expected count 1 after reopen, got %d", c)
	}

	got, err := cache2.Read("https://example.com/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Errorf("content mismatch:\ngot:  %q\nwant: %q", string(got), string(content))
	}
}

// TestJSCacheIndexPersistence verifies multiple entries survive
// the Close/reopen cycle and are stored in index.json.
func TestJSCacheIndexPersistence(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := cache.Save("https://a.com/1.js", "a.com", []byte("alpha")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.Save("https://b.com/2.js", "b.com", []byte("beta")); err != nil {
		t.Fatal(err)
	}
	if c := cache.Count(); c != 2 {
		t.Fatalf("expected count 2, got %d", c)
	}

	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify index.json exists on disk
	indexPath := filepath.Join(cacheDir, "index.json")
	if _, err := os.Stat(indexPath); err != nil {
		t.Fatalf("index.json should exist: %v", err)
	}

	// Re-open and verify both entries readable
	cache2, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if c := cache2.Count(); c != 2 {
		t.Errorf("expected count 2 after reopen, got %d", c)
	}

	got1, err := cache2.Read("https://a.com/1.js")
	if err != nil {
		t.Fatal(err)
	}
	if string(got1) != "alpha" {
		t.Errorf("expected 'alpha', got %q", string(got1))
	}

	got2, err := cache2.Read("https://b.com/2.js")
	if err != nil {
		t.Fatal(err)
	}
	if string(got2) != "beta" {
		t.Errorf("expected 'beta', got %q", string(got2))
	}

	// Unknown URL returns nil, not error
	got3, err := cache2.Read("https://unknown.com/none.js")
	if err != nil {
		t.Fatal(err)
	}
	if got3 != nil {
		t.Errorf("expected nil for unknown URL, got %q", string(got3))
	}
}

// TestJSCache_CloseTwice verifies Close() is idempotent.
func TestJSCache_CloseTwice(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	if err := cache.Close(); err != nil {
		t.Errorf("first Close: %v", err)
	}
	if err := cache.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// TestJSCache_SaveAfterClose verifies Save() returns an error after Close().
func TestJSCache_SaveAfterClose(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}

	_, _, err = cache.Save("https://x.com/s.js", "x.com", []byte("data"))
	if err == nil {
		t.Fatal("expected error saving to closed cache")
	}
}

// TestJSCache_EmptyContent verifies caching zero-byte files.
func TestJSCache_EmptyContent(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	_, size, err := cache.Save("https://x.com/empty.js", "x.com", []byte{})
	if err != nil {
		t.Fatal(err)
	}
	if size != 0 {
		t.Errorf("expected size 0 for empty content, got %d", size)
	}

	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}

	cache2, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	got, err := cache2.Read("https://x.com/empty.js")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty content, got %d bytes", len(got))
	}
}

// TestJSCache_DuplicateURL verifies overwriting an existing URL.
func TestJSCache_DuplicateURL(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := cache.Save("https://x.com/s.js", "x.com", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if c := cache.Count(); c != 1 {
		t.Fatalf("expected count 1, got %d", c)
	}

	// Overwrite with different content
	if _, _, err := cache.Save("https://x.com/s.js", "x.com", []byte("v2 is longer")); err != nil {
		t.Fatal(err)
	}
	if c := cache.Count(); c != 1 {
		t.Errorf("count should not increase on overwrite, got %d", c)
	}

	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}

	cache2, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cache2.Read("https://x.com/s.js")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v2 is longer" {
		t.Errorf("expected overwritten content, got %q", string(got))
	}
}

// TestJSCache_ConcurrentSaves verifies goroutine safety under concurrent writes.
func TestJSCache_ConcurrentSaves(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	urls := []string{
		"https://a.com/1.js", "https://b.com/2.js", "https://c.com/3.js",
		"https://d.com/4.js", "https://e.com/5.js",
	}

	for _, url := range urls {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			_, _, err := cache.Save(u, "example.com", []byte("content_"+u))
			if err != nil {
				t.Errorf("concurrent save: %v", err)
			}
		}(url)
	}
	wg.Wait()

	if c := cache.Count(); c != len(urls) {
		t.Errorf("expected count %d, got %d", len(urls), c)
	}

	// Close and re-open to verify all persisted
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	cache2, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if c := cache2.Count(); c != len(urls) {
		t.Errorf("expected count %d after reopen, got %d", len(urls), c)
	}
}

// TestJSCache_FileLayout verifies the directory structure on disk.
func TestJSCache_FileLayout(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := cache.Save("https://www.example.com/main.js", "www.example.com", []byte("app")); err != nil {
		t.Fatal(err)
	}
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify index.json exists
	if _, err := os.Stat(filepath.Join(cacheDir, "index.json")); err != nil {
		t.Errorf("index.json missing: %v", err)
	}

	// Verify host subdirectory was created (dots preserved, colons replaced)
	if _, err := os.Stat(filepath.Join(cacheDir, "www.example.com")); err != nil {
		t.Errorf("host directory missing: %v", err)
	}
}

// TestJSCache_SpecialChars verifies hostnames with special chars are sanitised.
func TestJSCache_SpecialChars(t *testing.T) {
	cacheDir := t.TempDir()
	cache, err := NewJSCacheManager(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := cache.Save("https://api.example.com:8080/app.js", "api.example.com:8080", []byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}

	// Check directory name had colons sanitised to underscores, dots preserved
	if _, err := os.Stat(filepath.Join(cacheDir, "api.example.com_8080")); err != nil {
		t.Errorf("colons in hostname should be replaced: %v", err)
	}
}
