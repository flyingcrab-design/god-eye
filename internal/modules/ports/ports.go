// Package ports runs a TCP connect scan on the common ports list for every
// resolved host. Drains the store at start; also reacts to late DNSResolved
// events for concurrent discovery phases.
package ports

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"god-eye/internal/eventbus"
	"god-eye/internal/module"
	"god-eye/internal/scanner"
	"god-eye/internal/store"
)

const ModuleName = "ports.scan"

type portsModule struct{}

func Register() { module.Register(&portsModule{}) }

func (*portsModule) Name() string                   { return ModuleName }
func (*portsModule) Phase() module.Phase            { return module.PhaseEnrichment }
func (*portsModule) Consumes() []eventbus.EventType { return []eventbus.EventType{eventbus.EventDNSResolved} }
func (*portsModule) Produces() []eventbus.EventType { return nil }
func (*portsModule) DefaultEnabled() bool           { return true }

func (*portsModule) Run(mctx module.Context) error {
	if mctx.Config.Bool("no_ports", false) {
		return nil
	}
	timeout := mctx.Config.Int("timeout", 5)
	portList := parsePorts(mctx.Config.String("ports", ""))

	processed := make(map[string]struct{})
	var mu sync.Mutex
	shouldProcess := func(host string) bool {
		mu.Lock()
		defer mu.Unlock()
		if _, ok := processed[host]; ok {
			return false
		}
		processed[host] = struct{}{}
		return true
	}

	scan := func(host string, ip string) {
		if mctx.Ctx.Err() != nil {
			return
		}
		open := scanner.ScanPorts(ip, portList, timeout)
		if len(open) == 0 {
			return
		}
		_ = mctx.Store.Upsert(mctx.Ctx, host, func(h *store.Host) {
			h.Ports = append(h.Ports, open...)
		})
	}

	var wg sync.WaitGroup

	// Drain.
	for _, h := range mctx.Store.All(mctx.Ctx) {
		if h == nil || h.Subdomain == "" || len(h.IPs) == 0 {
			continue
		}
		if !shouldProcess(h.Subdomain) {
			continue
		}
		host := h.Subdomain
		ip := h.IPs[0]
		wg.Add(1)
		go func() { defer wg.Done(); scan(host, ip) }()
	}

	// Late events.
	sub := mctx.Bus.Subscribe(eventbus.EventDNSResolved, func(_ context.Context, e eventbus.Event) {
		ev, ok := e.(eventbus.DNSResolved)
		if !ok || len(ev.IPs) == 0 {
			return
		}
		if !shouldProcess(ev.Subdomain) {
			return
		}
		host := ev.Subdomain
		ip := ev.IPs[0]
		wg.Add(1)
		go func() { defer wg.Done(); scan(host, ip) }()
	})
	defer sub.Unsubscribe()

	select {
	case <-time.After(500 * time.Millisecond):
	case <-mctx.Ctx.Done():
	}

	wg.Wait()
	return nil
}

func parsePorts(s string) []int {
	s = strings.TrimSpace(s)
	if s == "" {
		return []int{80, 443, 8080, 8443}
	}
	var out []int
	for _, p := range strings.Split(s, ",") {
		var port int
		if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &port); err == nil && port > 0 && port < 65536 {
			out = append(out, port)
		}
	}
	if len(out) == 0 {
		return []int{80, 443, 8080, 8443}
	}
	return out
}
