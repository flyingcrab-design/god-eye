package store

import (
	"context"
	"time"
)

// StoreSnapshot is the serializable form of MemoryStore for AI replay.
// All time.Time fields are serialized as RFC3339 strings so JSON encoding
// is stable across platforms.
type StoreSnapshot struct {
	Version     string                   `json:"version"`
	CreatedAt   time.Time                `json:"created_at"`
	Target      string                   `json:"target"`
	Hosts       map[string]*HostSnapshot `json:"hosts"`
	JSCachePath string                   `json:"js_cache_path,omitempty"`
}

// HostSnapshot mirrors store.Host with JSON tags and string timestamps.
type HostSnapshot struct {
	Subdomain string   `json:"subdomain"`
	IPs       []string `json:"ips,omitempty"`
	CNAME     string   `json:"cname,omitempty"`
	PTR       string   `json:"ptr,omitempty"`

	ASN     string `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"`
	City    string `json:"city,omitempty"`

	URL           string            `json:"url,omitempty"`
	StatusCode    int               `json:"status_code,omitempty"`
	ContentLength int64             `json:"content_length,omitempty"`
	Title         string            `json:"title,omitempty"`
	Server        string            `json:"server,omitempty"`
	Technologies  []string          `json:"technologies,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	ResponseMs    int64             `json:"response_ms,omitempty"`

	TLSVersion     string              `json:"tls_version,omitempty"`
	TLSIssuer      string              `json:"tls_issuer,omitempty"`
	TLSExpiry      string              `json:"tls_expiry,omitempty"`
	TLSSelfSigned  bool                `json:"tls_self_signed,omitempty"`
	TLSAltNames    []string            `json:"tls_alt_names,omitempty"`
	TLSFingerprint *TLSFingerprintSnap `json:"tls_fingerprint,omitempty"`

	CloudProvider string `json:"cloud_provider,omitempty"`
	WAF           string `json:"waf,omitempty"`
	Ports         []int  `json:"ports,omitempty"`

	Vulnerabilities []VulnSnapshot  `json:"vulnerabilities,omitempty"`
	Secrets         []SecretSnapshot `json:"secrets,omitempty"`
	CVEs            []CVESnapshot   `json:"cves,omitempty"`
	AIFindings      []AIFindingSnap `json:"ai_findings,omitempty"`
	Takeover        *TakeoverSnap   `json:"takeover,omitempty"`

	DiscoveredVia []string  `json:"discovered_via,omitempty"`
	FirstSeen     string    `json:"first_seen,omitempty"`
	LastUpdated   string    `json:"last_updated,omitempty"`
	JSFiles       []JSEntry `json:"js_files,omitempty"`
}

// --- Embedded types ---------------------------------------------------------

type TLSFingerprintSnap struct {
	Vendor        string   `json:"vendor"`
	Product       string   `json:"product"`
	Version       string   `json:"version"`
	ApplianceKind string   `json:"appliance_kind"`
	InternalHosts []string `json:"internal_hosts,omitempty"`
}

type VulnSnapshot struct {
	ID          string   `json:"id,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Severity    string   `json:"severity"`
	URL         string   `json:"url,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	CVEs        []string `json:"cves,omitempty"`
	OWASP       string   `json:"owasp,omitempty"`
	CVSS        float64  `json:"cvss,omitempty"`
	FoundAt     string   `json:"found_at,omitempty"`
}

type SecretSnapshot struct {
	Kind        string `json:"kind"`
	Match       string `json:"match,omitempty"`
	Value       string `json:"value,omitempty"`
	Location    string `json:"location,omitempty"`
	Validated   bool   `json:"validated"`
	Severity    string `json:"severity"`
	Description string `json:"description,omitempty"`
	FoundAt     string `json:"found_at,omitempty"`
}

type CVESnapshot struct {
	ID          string  `json:"id"`
	Technology  string  `json:"technology,omitempty"`
	Version     string  `json:"version,omitempty"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss,omitempty"`
	Description string  `json:"description,omitempty"`
	URL         string  `json:"url,omitempty"`
	InKEV       bool    `json:"in_kev"`
	FoundAt     string  `json:"found_at,omitempty"`
}

type AIFindingSnap struct {
	Agent       string   `json:"agent"`
	Model       string   `json:"model,omitempty"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	CVEs        []string `json:"cves,omitempty"`
	OWASP       string   `json:"owasp,omitempty"`
	Confidence  float64  `json:"confidence,omitempty"`
	FoundAt     string   `json:"found_at,omitempty"`
}

type TakeoverSnap struct {
	Service   string `json:"service"`
	CNAME     string `json:"cname,omitempty"`
	Evidence  string `json:"evidence,omitempty"`
	PoC       string `json:"poc,omitempty"`
	Confirmed bool   `json:"confirmed"`
	FoundAt   string `json:"found_at,omitempty"`
}
// --- Conversion helpers ----------------------------------------------------

// SnapshotFromStore serialises a MemoryStore into a StoreSnapshot.
func SnapshotFromStore(s *MemoryStore, ctx context.Context, jsCachePath string) (*StoreSnapshot, error) {
	hosts := s.All(ctx)
	snap := &StoreSnapshot{
		Version:   "1.0",
		CreatedAt: time.Now(),
		JSCachePath: jsCachePath,
		Hosts:     make(map[string]*HostSnapshot, len(hosts)),
	}
	for _, h := range hosts {
		if h == nil {
			continue
		}
		snap.Hosts[h.Subdomain] = hostToSnapshot(h)
		if snap.Target == "" && h.Subdomain != "" {
			// Extract target from first host's TLD
		}
	}
	// Target is best-effort from any host's subdomain
	for _, h := range hosts {
		if h != nil && h.Subdomain != "" {
			snap.Target = extractDomain(h.Subdomain)
			if snap.Target != "" {
				break
			}
		}
	}
	return snap, nil
}

// Restore loads snapshot data into the given MemoryStore. Clears existing hosts.
func (s *StoreSnapshot) Restore(target *MemoryStore) error {
	target.mu.Lock()
	target.hosts = make(map[string]*Host, len(s.Hosts))
	target.mu.Unlock()
	for name, snap := range s.Hosts {
		if snap == nil {
			continue
		}
		h := snapshotToHost(snap)
		// Directly set into the store bypassing Upsert for bulk load
		target.mu.Lock()
		target.hosts[name] = h
		target.mu.Unlock()
	}
	return nil
}

// --- Internal conversions --------------------------------------------------

func hostToSnapshot(h *Host) *HostSnapshot {
	s := &HostSnapshot{
		Subdomain: h.Subdomain,
		IPs:       copyStrings(h.IPs),
		CNAME:     h.CNAME,
		PTR:       h.PTR,

		ASN:     h.ASN,
		Org:     h.Org,
		Country: h.Country,
		City:    h.City,

		URL:           h.URL,
		StatusCode:    h.StatusCode,
		ContentLength: h.ContentLength,
		Title:         h.Title,
		Server:        h.Server,
		Technologies:  copyStrings(h.Technologies),
		Headers:       copyMap(h.Headers),
		ResponseMs:    h.ResponseMs,

		TLSVersion:    h.TLSVersion,
		TLSIssuer:     h.TLSIssuer,
		TLSExpiry:     timeToStr(h.TLSExpiry),
		TLSSelfSigned: h.TLSSelfSigned,
		TLSAltNames:   copyStrings(h.TLSAltNames),

		CloudProvider: h.CloudProvider,
		WAF:           h.WAF,
		Ports:         copyInts(h.Ports),

		DiscoveredVia: copyStrings(h.DiscoveredVia),
		FirstSeen:     timeToStr(h.FirstSeen),
		LastUpdated:   timeToStr(h.LastUpdated),
	}

	if h.TLSFingerprint != nil {
		s.TLSFingerprint = &TLSFingerprintSnap{
			Vendor:        h.TLSFingerprint.Vendor,
			Product:       h.TLSFingerprint.Product,
			Version:       h.TLSFingerprint.Version,
			ApplianceKind: h.TLSFingerprint.ApplianceKind,
			InternalHosts: copyStrings(h.TLSFingerprint.InternalHosts),
		}
	}

	if h.Takeover != nil {
		s.Takeover = &TakeoverSnap{
			Service:   h.Takeover.Service,
			CNAME:     h.Takeover.CNAME,
			Evidence:  h.Takeover.Evidence,
			PoC:       h.Takeover.PoC,
			Confirmed: h.Takeover.Confirmed,
			FoundAt:   timeToStr(h.Takeover.FoundAt),
		}
	}

	s.Vulnerabilities = make([]VulnSnapshot, len(h.Vulnerabilities))
	for i, v := range h.Vulnerabilities {
		s.Vulnerabilities[i] = VulnSnapshot{
			ID: v.ID, Title: v.Title, Description: v.Description,
			Severity: v.Severity, URL: v.URL, Evidence: v.Evidence,
			Remediation: v.Remediation, CVEs: copyStrings(v.CVEs),
			OWASP: v.OWASP, CVSS: v.CVSS, FoundAt: timeToStr(v.FoundAt),
		}
	}

	s.Secrets = make([]SecretSnapshot, len(h.Secrets))
	for i, sec := range h.Secrets {
		s.Secrets[i] = SecretSnapshot{
			Kind: sec.Kind, Match: sec.Match, Value: sec.Value,
			Location: sec.Location, Validated: sec.Validated,
			Severity: sec.Severity, Description: sec.Description,
			FoundAt: timeToStr(sec.FoundAt),
		}
	}

	s.CVEs = make([]CVESnapshot, len(h.CVEs))
	for i, cve := range h.CVEs {
		s.CVEs[i] = CVESnapshot{
			ID: cve.ID, Technology: cve.Technology, Version: cve.Version,
			Severity: cve.Severity, CVSS: cve.CVSS, Description: cve.Description,
			URL: cve.URL, InKEV: cve.InKEV, FoundAt: timeToStr(cve.FoundAt),
		}
	}

	s.AIFindings = make([]AIFindingSnap, len(h.AIFindings))
	for i, ai := range h.AIFindings {
		s.AIFindings[i] = AIFindingSnap{
			Agent: ai.Agent, Model: ai.Model, Severity: ai.Severity,
			Title: ai.Title, Description: ai.Description, Evidence: ai.Evidence,
			CVEs: copyStrings(ai.CVEs), OWASP: ai.OWASP,
			Confidence: ai.Confidence, FoundAt: timeToStr(ai.FoundAt),
		}
	}

	s.JSFiles = make([]JSEntry, len(h.JSFiles))
	for i, js := range h.JSFiles {
		s.JSFiles[i] = js
	}

	return s
}

func snapshotToHost(s *HostSnapshot) *Host {
	h := &Host{
		Subdomain: s.Subdomain,
		IPs:       copyStrings(s.IPs),
		CNAME:     s.CNAME,
		PTR:       s.PTR,

		ASN:     s.ASN,
		Org:     s.Org,
		Country: s.Country,
		City:    s.City,

		URL:           s.URL,
		StatusCode:    s.StatusCode,
		ContentLength: s.ContentLength,
		Title:         s.Title,
		Server:        s.Server,
		Technologies:  copyStrings(s.Technologies),
		Headers:       copyMap(s.Headers),
		ResponseMs:    s.ResponseMs,

		TLSVersion:    s.TLSVersion,
		TLSIssuer:     s.TLSIssuer,
		TLSExpiry:     parseTime(s.TLSExpiry),
		TLSSelfSigned: s.TLSSelfSigned,
		TLSAltNames:   copyStrings(s.TLSAltNames),

		CloudProvider: s.CloudProvider,
		WAF:           s.WAF,
		Ports:         copyInts(s.Ports),

		DiscoveredVia: copyStrings(s.DiscoveredVia),
		FirstSeen:     parseTime(s.FirstSeen),
		LastUpdated:   parseTime(s.LastUpdated),
	}

	if s.TLSFingerprint != nil {
		h.TLSFingerprint = &TLSFingerprint{
			Vendor:        s.TLSFingerprint.Vendor,
			Product:       s.TLSFingerprint.Product,
			Version:       s.TLSFingerprint.Version,
			ApplianceKind: s.TLSFingerprint.ApplianceKind,
			InternalHosts: copyStrings(s.TLSFingerprint.InternalHosts),
		}
	}

	if s.Takeover != nil {
		h.Takeover = &Takeover{
			Service:   s.Takeover.Service,
			CNAME:     s.Takeover.CNAME,
			Evidence:  s.Takeover.Evidence,
			PoC:       s.Takeover.PoC,
			Confirmed: s.Takeover.Confirmed,
			FoundAt:   parseTime(s.Takeover.FoundAt),
		}
	}

	h.Vulnerabilities = make([]Vulnerability, len(s.Vulnerabilities))
	for i, v := range s.Vulnerabilities {
		h.Vulnerabilities[i] = Vulnerability{
			ID: v.ID, Title: v.Title, Description: v.Description,
			Severity: v.Severity, URL: v.URL, Evidence: v.Evidence,
			Remediation: v.Remediation, CVEs: copyStrings(v.CVEs),
			OWASP: v.OWASP, CVSS: v.CVSS, FoundAt: parseTime(v.FoundAt),
		}
	}

	h.Secrets = make([]Secret, len(s.Secrets))
	for i, sec := range s.Secrets {
		h.Secrets[i] = Secret{
			Kind: sec.Kind, Match: sec.Match, Value: sec.Value,
			Location: sec.Location, Validated: sec.Validated,
			Severity: sec.Severity, Description: sec.Description,
			FoundAt: parseTime(sec.FoundAt),
		}
	}

	h.CVEs = make([]CVE, len(s.CVEs))
	for i, cve := range s.CVEs {
		h.CVEs[i] = CVE{
			ID: cve.ID, Technology: cve.Technology, Version: cve.Version,
			Severity: cve.Severity, CVSS: cve.CVSS, Description: cve.Description,
			URL: cve.URL, InKEV: cve.InKEV, FoundAt: parseTime(cve.FoundAt),
		}
	}

	h.AIFindings = make([]AIFinding, len(s.AIFindings))
	for i, ai := range s.AIFindings {
		h.AIFindings[i] = AIFinding{
			Agent: ai.Agent, Model: ai.Model, Severity: ai.Severity,
			Title: ai.Title, Description: ai.Description, Evidence: ai.Evidence,
			CVEs: copyStrings(ai.CVEs), OWASP: ai.OWASP,
			Confidence: ai.Confidence, FoundAt: parseTime(ai.FoundAt),
		}
	}

	h.JSFiles = make([]JSEntry, len(s.JSFiles))
	for i, js := range s.JSFiles {
		h.JSFiles[i] = js
	}

	return h
}

// --- utility helpers --------------------------------------------------------

func copyStrings(s []string) []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s))
	copy(out, s)
	return out
}

func copyInts(s []int) []int {
	if s == nil {
		return nil
	}
	out := make([]int, len(s))
	copy(out, s)
	return out
}

func copyMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func timeToStr(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func extractDomain(subdomain string) string {
	// Best-effort: return the domain portion (last 2 dot-separated parts)
	// of a fully-qualified subdomain. This is used for metadata only.
	// e.g. "www.example.com" → "example.com", "example.com" → "example.com"
	parts := 0
	for i := len(subdomain) - 1; i >= 0; i-- {
		if subdomain[i] == '.' {
			parts++
			if parts == 2 {
				return subdomain[i+1:]
			}
		}
	}
	return subdomain
}
