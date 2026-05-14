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

// DefaultCacheBuf specifies the buffered channel size for write jobs.
// 10,000 entries handles peak bursts from concurrent JS downloads
// on large targets (e.g. 5,000 hostnames x 5 JS files each).
const DefaultCacheBuf = 10000

// JSCacheManager manages a directory of cached JS file contents.
// Disk I/O is done by a single writer goroutine. The entries map is
// protected by a RWMutex for concurrent reads, but the writer only
// holds the write lock during fast map updates (not during disk I/O).
//
// This means 50+ concurrent HTTP goroutines can Save() simultaneously
// without blocking each other on mutex contention. They all enqueue
// work to a buffered channel and wait individually for their result.
type JSCacheManager struct {
	RootPath string

	// Writer goroutine communication.
	writes chan writeJob   // buffered channel for Save() callers
	closeOnce sync.Once
	done    chan struct{}
	wg      sync.WaitGroup

	// entries is protected by mu for concurrent read access. The writer
	// goroutine acquires mu.Lock() only during fast map mutations, NOT
	// during disk I/O. Readers acquire mu.RLock().
	mu      sync.RWMutex
	entries map[string]JSCacheEntry

	// dirsCreated caches which host directories exist, avoiding repeated
	// os.MkdirAll calls for the same hostname. Only accessed by the
	// writer goroutine — no locking needed.
	dirsCreated map[string]bool
}

// writeJob is sent to the writer goroutine for each Save call.
type writeJob struct {
	URL      string
	Hostname string
	Content  []byte
	Result   chan<- writeResult
}

type writeResult struct {
	CachePath string
	Size      int
	Err       error
}

// NewJSCacheManager opens or creates a JS cache directory.
// Loads existing index.json if present, starts the writer goroutine.
func NewJSCacheManager(rootPath string) (*JSCacheManager, error) {
	if err := os.MkdirAll(rootPath, 0755); err != nil {
		return nil, fmt.Errorf("js cache mkdir: %w", err)
	}
	m := &JSCacheManager{
		RootPath:    rootPath,
		writes:      make(chan writeJob, DefaultCacheBuf),
		done:        make(chan struct{}),
		entries:     make(map[string]JSCacheEntry),
		dirsCreated: make(map[string]bool),
	}
	// Load existing index if present (append-only mode).
	indexPath := filepath.Join(rootPath, "index.json")
	if data, err := os.ReadFile(indexPath); err == nil {
		var manifest JSCacheManifest
		if json.Unmarshal(data, &manifest) == nil {
			m.mu.Lock()
			for url, entry := range manifest.Entries {
				m.entries[url] = entry
			}
			m.mu.Unlock()
		}
	}
	// Start the writer goroutine.
	m.wg.Add(1)
	go m.writer()
	return m, nil
}

// DefaultCache is the global JS cache manager for the scanner package.
// Set before a scan run to enable automatic JS content caching.
var DefaultCache *JSCacheManager

// CacheClosed is set to true when the default cache is closed.
var CacheClosed bool

// Save enqueues JS content for caching. Returns (cachePath, size, nil) on
// success. The caller blocks until the writer goroutine processes the job
// (result channel wait), not on a shared mutex. With a 10,000-entry buffer,
// callers rarely block on enqueue — they only wait for their own result.
func (m *JSCacheManager) Save(url string, hostname string, content []byte) (cachePath string, size int, err error) {
	// Fast-path: check if already closed before attempting send.
	select {
	case <-m.done:
		return "", 0, fmt.Errorf("js cache manager is closed")
	default:
	}
	result := make(chan writeResult, 1)
	select {
	case m.writes <- writeJob{URL: url, Hostname: hostname, Content: content, Result: result}:
		r := <-result
		return r.CachePath, r.Size, r.Err
	case <-m.done:
		return "", 0, fmt.Errorf("js cache manager is closed")
	}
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

// Close signals the writer goroutine to finish, waits for all queued
// writes, and writes the index.json manifest. Idempotent.
func (m *JSCacheManager) Close() error {
	m.closeOnce.Do(func() {
		close(m.done)
		m.wg.Wait() // writer drains channel and writes index
	})
	return nil
}

// --- Writer goroutine -------------------------------------------------------

// writer processes Save() jobs sequentially on a single goroutine.
// This avoids thundering-herd on the filesystem during concurrent JS
// downloads from hundreds of hosts.
func (m *JSCacheManager) writer() {
	defer m.wg.Done()
	for {
		select {
		case job := <-m.writes:
			cachePath, size, err := m.writeFile(job.URL, job.Hostname, job.Content)
			if err != nil {
				job.Result <- writeResult{Err: err}
			} else {
				job.Result <- writeResult{CachePath: cachePath, Size: size}
			}
		case <-m.done:
			m.drainWrites()
			m.writeIndex()
			return
		}
	}
}

// drainWrites processes any remaining jobs in the channel buffer.
func (m *JSCacheManager) drainWrites() {
	for {
		select {
		case job := <-m.writes:
			cachePath, size, err := m.writeFile(job.URL, job.Hostname, job.Content)
			if err != nil {
				job.Result <- writeResult{Err: err}
			} else {
				job.Result <- writeResult{CachePath: cachePath, Size: size}
			}
		default:
			return
		}
	}
}

// writeFile performs disk I/O (outside the entries mutex) and updates the
// entries map (under the write lock, but this is fast — nanoseconds).
func (m *JSCacheManager) writeFile(url, hostname string, content []byte) (string, int, error) {
	h := sha256.Sum256(content)
	hashStr := hex.EncodeToString(h[:8])
	hostDir := sanitiseDirName(hostname)
	localPath := filepath.Join(hostDir, hashStr+".js")
	fullPath := filepath.Join(m.RootPath, localPath)

	// Only mkdir once per host per scan (no mutex — writer is single-goroutine).
	if !m.dirsCreated[hostDir] {
		hostFullDir := filepath.Join(m.RootPath, hostDir)
		if err := os.MkdirAll(hostFullDir, 0755); err != nil {
			return "", 0, fmt.Errorf("js cache mkdir host: %w", err)
		}
		m.dirsCreated[hostDir] = true
	}

	// Write to disk (slow, no mutex held).
	if err := os.WriteFile(fullPath, content, 0644); err != nil {
		return "", 0, fmt.Errorf("js cache write: %w", err)
	}

	// Update entries map (fast, brief write lock).
	entry := JSCacheEntry{
		Hostname:  hostname,
		FileHash:  hashStr,
		CacheFile: localPath,
		Size:      len(content),
	}
	m.mu.Lock()
	m.entries[url] = entry
	m.mu.Unlock()

	return localPath, len(content), nil
}

// writeIndex persists the manifest to index.json under the write lock
// (the index is built from the entries map).
func (m *JSCacheManager) writeIndex() error {
	m.mu.RLock()
	entries := make(map[string]JSCacheEntry, len(m.entries))
	for k, v := range m.entries {
		entries[k] = v
	}
	m.mu.RUnlock()

	manifest := JSCacheManifest{
		CreatedAt: filepath.Base(m.RootPath),
		Entries:   entries,
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("js cache marshal index: %w", err)
	}
	return os.WriteFile(filepath.Join(m.RootPath, "index.json"), data, 0644)
}

// --- Utility ----------------------------------------------------------------

// sanitiseDirName replaces characters unsafe for directory names.
func sanitiseDirName(name string) string {
	replacer := strings.NewReplacer(
		"/", "_", "\\", "_", ":", "_",
		"*", "_", "?", "_", "\"", "_",
		"<", "_", ">", "_", "|", "_",
	)
	return replacer.Replace(name)
}
