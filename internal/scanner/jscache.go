package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// JSCacheManifest is written to <cacheRoot>/index.json on Close.
type JSCacheManifest struct {
	CreatedAt string                `json:"created_at"`
	Entries   map[string]JSCacheEntry `json:"entries"`
}

// JSCacheEntry records metadata for one cached JS file.
type JSCacheEntry struct {
	Hostname  string `json:"hostname"`
	FileHash  string `json:"file_hash"`
	CacheFile string `json:"cache_file"`
	Size      int    `json:"size"`
}

// JSCacheManager manages a directory of cached JS file contents.
type JSCacheManager struct {
	RootPath string
	mu       sync.RWMutex
	entries  map[string]JSCacheEntry // URL -> JSCacheEntry
	closed   bool
}

// NewJSCacheManager opens or creates a JS cache directory.
// Loads existing index.json if present for append-only use.
func NewJSCacheManager(rootPath string) (*JSCacheManager, error) {
	if err := os.MkdirAll(rootPath, 0755); err != nil {
		return nil, fmt.Errorf("js cache mkdir: %w", err)
	}
	m := &JSCacheManager{
		RootPath: rootPath,
		entries:  make(map[string]JSCacheEntry),
	}
	// Load existing index if present
	indexPath := filepath.Join(rootPath, "index.json")
	if data, err := os.ReadFile(indexPath); err == nil {
		var manifest JSCacheManifest
		if json.Unmarshal(data, &manifest) == nil {
			for url, entry := range manifest.Entries {
				m.entries[url] = entry
			}
		}
	}
	return m, nil
}

// DefaultCache is the global JS cache manager for the scanner package.
// Set before a scan run to enable automatic JS content caching in
// analyzeJSContent. Must be non-nil to activate.
var DefaultCache *JSCacheManager

// CacheClosed is set to true when the default cache is closed.
var CacheClosed bool

// Save writes content to the cache indexed by URL.
func (m *JSCacheManager) Save(url string, hostname string, content []byte) (cachePath string, size int, err error) {
	h := sha256.Sum256(content)
	hashStr := hex.EncodeToString(h[:8])
	hostDir := sanitiseDirName(hostname)
	localPath := filepath.Join(hostDir, hashStr+".js")
	fullPath := filepath.Join(m.RootPath, localPath)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", 0, fmt.Errorf("js cache manager is closed")
	}

	hostFullDir := filepath.Join(m.RootPath, hostDir)
	if err := os.MkdirAll(hostFullDir, 0755); err != nil {
		return "", 0, fmt.Errorf("js cache mkdir host: %w", err)
	}
	if err := os.WriteFile(fullPath, content, 0644); err != nil {
		return "", 0, fmt.Errorf("js cache write: %w", err)
	}

	m.entries[url] = JSCacheEntry{
		Hostname:  hostname,
		FileHash:  hashStr,
		CacheFile: localPath,
		Size:      len(content),
	}
	return localPath, len(content), nil
}

// Read retrieves cached content by URL. Returns (nil, nil) if not cached.
func (m *JSCacheManager) Read(url string) ([]byte, error) {
	m.mu.RLock()
	entry, ok := m.entries[url]
	m.mu.RUnlock()
	if !ok {
		return nil, nil
	}
	return os.ReadFile(filepath.Join(m.RootPath, entry.CacheFile))
}

// Entries returns a copy of all cache entries.
func (m *JSCacheManager) Entries() map[string]JSCacheEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]JSCacheEntry, len(m.entries))
	for k, v := range m.entries {
		out[k] = v
	}
	return out
}

// Count returns the number of cached JS files.
func (m *JSCacheManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.entries)
}

// Close writes the index.json manifest and marks the manager as closed.
func (m *JSCacheManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true

	manifest := JSCacheManifest{
		CreatedAt: filepath.Base(m.RootPath), // use dir name as timestamp proxy
		Entries:   m.entries,
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("js cache marshal index: %w", err)
	}
	return os.WriteFile(filepath.Join(m.RootPath, "index.json"), data, 0644)
}

// sanitiseDirName replaces characters unsafe for directory names.
func sanitiseDirName(name string) string {
	replacer := strings.NewReplacer(
		"/", "_", "\\", "_", ":", "_",
		"*", "_", "?", "_", "\"", "_",
		"<", "_", ">", "_", "|", "_",
	)
	return replacer.Replace(name)
}
