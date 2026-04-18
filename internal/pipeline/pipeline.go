// Package pipeline coordinates v2 module execution. It builds a Module list
// from the registry, applies the ConfigView filter, then runs every selected
// module concurrently under a shared event bus and store.
//
// Unlike the legacy scanner.Run, this coordinator does NO domain-specific
// work of its own. Every phase (passive, brute, resolve, probe, security,
// AI, reporting) is a Module. Ordering emerges from events, with explicit
// phase barriers for phases that must complete before downstream begins.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"god-eye/internal/config"
	"god-eye/internal/eventbus"
	"god-eye/internal/module"
	"god-eye/internal/store"
)

// Pipeline is the v2 scan coordinator.
type Pipeline struct {
	cfg    *config.Config
	view   *config.View
	bus    *eventbus.Bus
	store  store.Store
	modReg *module.Registry

	// ownBus / ownStore indicate resources created by this Pipeline that
	// must be closed on Shutdown. Injected resources are left to the caller.
	ownBus   bool
	ownStore bool
}

// Options are optional overrides for New. Empty fields mean "use defaults".
type Options struct {
	Bus      *eventbus.Bus    // injected bus; defaults to a new one
	Store    store.Store      // injected store; defaults to NewMemoryStore
	Registry *module.Registry // registry to draw modules from; defaults to module.Default()
	Buffer   int              // bus buffer size when creating default bus
}

// New creates a Pipeline from cfg and opts. The pipeline is ready to Run.
// A non-nil Config is required.
func New(cfg *config.Config, opts Options) (*Pipeline, error) {
	if cfg == nil {
		return nil, errors.New("pipeline.New: nil config")
	}

	p := &Pipeline{
		cfg:    cfg,
		view:   config.NewView(cfg),
		modReg: opts.Registry,
	}
	if p.modReg == nil {
		p.modReg = module.Default()
	}

	if opts.Bus != nil {
		p.bus = opts.Bus
	} else {
		buf := opts.Buffer
		if buf <= 0 {
			buf = 4096
		}
		p.bus = eventbus.New(buf)
		p.ownBus = true
	}

	if opts.Store != nil {
		p.store = opts.Store
	} else {
		p.store = store.NewMemoryStore()
		p.ownStore = true
	}

	return p, nil
}

// Bus returns the underlying event bus. Useful for attaching external
// subscribers (TUI, metrics, log sinks) before calling Run.
func (p *Pipeline) Bus() *eventbus.Bus { return p.bus }

// Store returns the underlying store. Useful for post-scan querying or
// report generation outside of modules.
func (p *Pipeline) Store() store.Store { return p.store }

// Run executes the selected modules. Returns when every module has exited
// OR ctx is canceled. The returned error aggregates any module errors via
// errors.Join.
//
// Execution semantics:
//   - ScanStarted is published first.
//   - Modules are grouped by Phase; each Phase is a barrier: phase N starts
//     only after every module in phase N-1 has returned.
//   - Within a phase, every module runs concurrently on its own goroutine.
//   - When all phases complete, ScanCompleted is published with stats, then
//     the bus is drained (if owned) and Shutdown is called.
func (p *Pipeline) Run(ctx context.Context) error {
	selected := p.modReg.Select(p.view)
	if len(selected) == 0 {
		return errors.New("pipeline.Run: no modules selected — check config and module registrations")
	}

	// Group modules by phase.
	byPhase := make(map[module.Phase][]module.Module)
	for _, m := range selected {
		byPhase[m.Phase()] = append(byPhase[m.Phase()], m)
	}

	// Sort modules within each phase for deterministic start order.
	for _, ms := range byPhase {
		sort.SliceStable(ms, func(i, j int) bool { return ms[i].Name() < ms[j].Name() })
	}

	started := time.Now()
	p.publishScanStarted()

	var moduleErrs []error
	var errsMu sync.Mutex

	// Iterate phases in canonical order.
	for _, phase := range phaseOrder {
		modules := byPhase[phase]
		if len(modules) == 0 {
			continue
		}

		phaseStart := time.Now()
		p.publishPhaseStarted(phase)

		var wg sync.WaitGroup
		for _, m := range modules {
			m := m
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil {
						p.publishModuleError(m.Name(), fmt.Errorf("panic: %v", r), true)
						errsMu.Lock()
						moduleErrs = append(moduleErrs, fmt.Errorf("%s panicked: %v", m.Name(), r))
						errsMu.Unlock()
					}
				}()

				mctx := module.Context{
					Ctx:     ctx,
					Bus:     p.bus,
					Store:   p.store,
					Config:  p.view,
					Target:  p.cfg.Domain,
					Profile: p.cfg.Profile,
				}
				if err := m.Run(mctx); err != nil && !errors.Is(err, context.Canceled) {
					p.publishModuleError(m.Name(), err, false)
					errsMu.Lock()
					moduleErrs = append(moduleErrs, fmt.Errorf("%s: %w", m.Name(), err))
					errsMu.Unlock()
				}
			}()
		}

		// Wait for this phase OR for ctx cancellation.
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()

		select {
		case <-done:
			// normal completion
		case <-ctx.Done():
			// wait (bounded) for goroutines to observe the cancellation
			wg.Wait()
		}

		p.publishPhaseCompleted(phase, time.Since(phaseStart))

		if ctx.Err() != nil {
			break
		}
	}

	p.publishScanCompleted(time.Since(started))

	if p.ownBus {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = p.bus.Close(shutdownCtx)
	}

	if len(moduleErrs) > 0 {
		return errors.Join(moduleErrs...)
	}
	return ctx.Err()
}

// Shutdown explicitly closes owned resources. Normally Run calls Shutdown
// automatically; use this when you want to reuse the pipeline or manage
// lifecycle externally.
func (p *Pipeline) Shutdown(ctx context.Context) error {
	var errs []error
	if p.ownBus {
		if err := p.bus.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if p.ownStore {
		if err := p.store.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// phaseOrder is the canonical sequence of pipeline phases. Modules may also
// declare phases not in this list — those are executed at the end in arbitrary
// order (but all still before ScanCompleted).
var phaseOrder = []module.Phase{
	module.PhaseSetup,
	module.PhaseDiscovery,
	module.PhaseResolution,
	module.PhaseEnrichment,
	module.PhaseAnalysis,
	module.PhaseReporting,
}

// --- event publishing helpers ---

func (p *Pipeline) publishScanStarted() {
	p.bus.Publish(context.Background(), eventbus.ScanStarted{
		EventMeta: eventbus.EventMeta{At: time.Now(), Source: "pipeline", Target: p.cfg.Domain},
		Target:    p.cfg.Domain,
		Profile:   p.cfg.Profile,
	})
}

func (p *Pipeline) publishScanCompleted(d time.Duration) {
	stats := map[string]int64{
		"hosts":     int64(p.store.Count(context.Background())),
		"published": int64(p.bus.Stats().Published),
		"delivered": int64(p.bus.Stats().Delivered),
		"dropped":   int64(p.bus.Stats().Dropped),
	}
	p.bus.Publish(context.Background(), eventbus.ScanCompleted{
		EventMeta: eventbus.EventMeta{At: time.Now(), Source: "pipeline", Target: p.cfg.Domain},
		Target:    p.cfg.Domain,
		Duration:  d,
		Stats:     stats,
	})
}

func (p *Pipeline) publishPhaseStarted(phase module.Phase) {
	p.bus.Publish(context.Background(), eventbus.PhaseStarted{
		EventMeta: eventbus.EventMeta{At: time.Now(), Source: "pipeline", Target: p.cfg.Domain},
		Phase:     string(phase),
	})
}

func (p *Pipeline) publishPhaseCompleted(phase module.Phase, d time.Duration) {
	p.bus.Publish(context.Background(), eventbus.PhaseCompleted{
		EventMeta: eventbus.EventMeta{At: time.Now(), Source: "pipeline", Target: p.cfg.Domain},
		Phase:     string(phase),
		Duration:  d,
	})
}

func (p *Pipeline) publishModuleError(name string, err error, fatal bool) {
	p.bus.Publish(context.Background(), eventbus.ModuleError{
		EventMeta: eventbus.EventMeta{At: time.Now(), Source: name, Target: p.cfg.Domain},
		Module:    name,
		Err:       err.Error(),
		Fatal:     fatal,
	})
}
