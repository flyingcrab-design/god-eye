// Package reversedns expands discovery by doing PTR sweeps on /24 blocks
// surrounding every resolved IP. Finds internal/forgotten hosts that share
// infrastructure with already-known subdomains.
//
// Intentionally conservative: only sweeps +/- 32 addresses around seen IPs
// to keep traffic bounded and avoid accidentally pulling a huge
// non-scoped ASN.
package reversedns

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"god-eye/internal/config"
	godns "god-eye/internal/dns"
	"god-eye/internal/eventbus"
	"god-eye/internal/module"
	"god-eye/internal/store"
)

const ModuleName = "discovery.reverse-dns"

type rdnsModule struct{}

func Register() { module.Register(&rdnsModule{}) }

func (*rdnsModule) Name() string                   { return ModuleName }
func (*rdnsModule) Phase() module.Phase            { return module.PhaseResolution }
func (*rdnsModule) Consumes() []eventbus.EventType { return []eventbus.EventType{eventbus.EventDNSResolved} }
func (*rdnsModule) Produces() []eventbus.EventType {
	return []eventbus.EventType{eventbus.EventSubdomainDiscovered}
}

// Opt-in: generates a lot of DNS queries; on by default for bugbounty profile.
func (*rdnsModule) DefaultEnabled() bool { return false }

const sweepRange = 16 // how many addresses to scan either side of each seed IP

func (*rdnsModule) Run(mctx module.Context) error {
	if !mctx.Config.Bool("reverse_dns", false) {
		return nil
	}
	target := mctx.Target
	timeout := mctx.Config.Int("timeout", 5)
	resolvers := parseResolvers(mctx.Config.String("resolvers", ""))

	seeds := mctx.Store.All(mctx.Ctx)
	seenIP := make(map[string]struct{})
	for _, h := range seeds {
		for _, ip := range h.IPs {
			seenIP[ip] = struct{}{}
		}
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for ip := range seenIP {
		for _, neighbor := range neighbors(ip, sweepRange) {
			if mctx.Ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(ipAddr string) {
				defer wg.Done()
				defer func() { <-sem }()

				name := godns.ResolvePTR(ipAddr, resolvers, timeout)
				if name == "" {
					return
				}
				name = strings.ToLower(strings.TrimSuffix(name, "."))
				if !strings.HasSuffix(name, "."+target) && name != target {
					return
				}
				_ = mctx.Store.Upsert(mctx.Ctx, name, func(h *store.Host) {
					store.AddIPs(h, []string{ipAddr})
					store.AddDiscoveryMethod(h, "reverse-dns")
				})
				mctx.Bus.Publish(mctx.Ctx, eventbus.SubdomainDiscovered{
					EventMeta: eventbus.EventMeta{At: time.Now(), Source: ModuleName, Target: name},
					Subdomain: name,
					Method:    "reverse-dns",
				})
			}(neighbor)
		}
	}
	wg.Wait()
	return nil
}

// neighbors returns IPv4 addresses within +/- rng of ip. IPv6 addresses
// are returned as a single-element slice (no sweep — address space too
// large, and we'd rarely find anything anyway).
func neighbors(ipStr string, rng int) []string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil
	}
	v4 := ip.To4()
	if v4 == nil {
		return []string{ipStr}
	}

	// Convert to uint32 for arithmetic.
	base := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])

	out := make([]string, 0, 2*rng+1)
	for delta := -rng; delta <= rng; delta++ {
		candidate := int64(base) + int64(delta)
		if candidate < 0 || candidate > 0xFFFFFFFF {
			continue
		}
		c := uint32(candidate)
		out = append(out, fmt.Sprintf("%d.%d.%d.%d", c>>24&0xFF, c>>16&0xFF, c>>8&0xFF, c&0xFF))
	}
	return out
}

func parseResolvers(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return config.DefaultResolvers
	}
	var out []string
	for _, r := range strings.Split(s, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !strings.Contains(r, ":") {
			r = r + ":53"
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return config.DefaultResolvers
	}
	return out
}
