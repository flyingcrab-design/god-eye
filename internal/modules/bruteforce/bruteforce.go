// Package bruteforce runs DNS brute-force against the target domain using
// the shipped or custom wordlist. Emits SubdomainDiscovered for every host
// that resolves (with optional wildcard filtering applied).
package bruteforce

import (
	"bufio"
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"god-eye/internal/config"
	godns "god-eye/internal/dns"
	"god-eye/internal/eventbus"
	"god-eye/internal/module"
	"god-eye/internal/store"
)

const ModuleName = "discovery.bruteforce"

type bruteModule struct{}

func Register() { module.Register(&bruteModule{}) }

func (*bruteModule) Name() string                   { return ModuleName }
func (*bruteModule) Phase() module.Phase            { return module.PhaseDiscovery }
func (*bruteModule) Consumes() []eventbus.EventType { return nil }
func (*bruteModule) Produces() []eventbus.EventType {
	return []eventbus.EventType{eventbus.EventSubdomainDiscovered}
}
func (*bruteModule) DefaultEnabled() bool { return true }

func (b *bruteModule) Run(mctx module.Context) error {
	if mctx.Config.Bool("no_brute", false) {
		return nil
	}

	target := mctx.Target
	wordlist := loadWordlist(mctx.Config.String("wordlist", ""))
	resolvers := parseResolvers(mctx.Config.String("resolvers", ""))
	timeout := mctx.Config.Int("timeout", 5)
	conc := mctx.Config.Int("concurrency", 500)
	if conc <= 0 {
		conc = 500
	}

	// Opportunistic wildcard detection: before brute, detect which IPs
	// (if any) the apex wildcards to, so we can filter hits that resolve
	// exclusively to those IPs.
	wd := godns.NewWildcardDetector(resolvers, timeout)
	wi := wd.Detect(target)
	wildcardIPs := make(map[string]struct{})
	if wi != nil && wi.IsWildcard {
		for _, ip := range wi.WildcardIPs {
			wildcardIPs[ip] = struct{}{}
		}
	}

	work := make(chan string, conc*2)
	var wg sync.WaitGroup
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w := range work {
				if mctx.Ctx.Err() != nil {
					return
				}
				sub := w + "." + target
				ips := godns.ResolveSubdomain(sub, resolvers, timeout)
				if len(ips) == 0 {
					continue
				}
				if allWildcard(ips, wildcardIPs) {
					continue
				}

				_ = mctx.Store.Upsert(mctx.Ctx, sub, func(h *store.Host) {
					store.AddIPs(h, ips)
					store.AddDiscoveryMethod(h, "brute")
				})

				mctx.Bus.Publish(mctx.Ctx, eventbus.SubdomainDiscovered{
					EventMeta: eventbus.EventMeta{At: time.Now(), Source: ModuleName, Target: sub},
					Subdomain: sub,
					Method:    "brute",
				})
			}
		}()
	}

loop:
	for _, w := range wordlist {
		select {
		case work <- w:
		case <-mctx.Ctx.Done():
			break loop
		}
	}
	close(work)
	wg.Wait()
	return nil
}

func allWildcard(ips []string, wc map[string]struct{}) bool {
	if len(wc) == 0 {
		return false
	}
	for _, ip := range ips {
		if _, ok := wc[ip]; !ok {
			return false
		}
	}
	return true
}

func loadWordlist(path string) []string {
	if path == "" {
		return config.DefaultWordlist
	}
	f, err := os.Open(path)
	if err != nil {
		return config.DefaultWordlist
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.TrimSpace(sc.Text())
		if w == "" || strings.HasPrefix(w, "#") {
			continue
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		return config.DefaultWordlist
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

// keep context import for symmetry with other modules
var _ = context.Canceled
