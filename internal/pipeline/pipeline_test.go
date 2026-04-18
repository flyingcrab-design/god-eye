package pipeline

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"god-eye/internal/config"
	"god-eye/internal/eventbus"
	"god-eye/internal/module"
	"god-eye/internal/store"
)

// --- test doubles --------------------------------------------------------

type spyModule struct {
	name    string
	phase   module.Phase
	run     func(mctx module.Context) error
	calls   atomic.Int32
	enabled bool
}

func (s *spyModule) Name() string                      { return s.name }
func (s *spyModule) Phase() module.Phase               { return s.phase }
func (s *spyModule) Consumes() []eventbus.EventType    { return nil }
func (s *spyModule) Produces() []eventbus.EventType    { return nil }
func (s *spyModule) DefaultEnabled() bool              { return s.enabled }
func (s *spyModule) Run(mctx module.Context) error {
	s.calls.Add(1)
	if s.run != nil {
		return s.run(mctx)
	}
	return nil
}

func mkModule(name string, phase module.Phase, enabled bool) *spyModule {
	return &spyModule{name: name, phase: phase, enabled: enabled}
}

func TestPipeline_RunsAllEnabledModules(t *testing.T) {
	r := module.NewRegistry()
	a := mkModule("a", module.PhaseDiscovery, true)
	b := mkModule("b", module.PhaseEnrichment, true)
	c := mkModule("c", module.PhaseReporting, true)
	off := mkModule("off", module.PhaseDiscovery, false)
	r.Register(a)
	r.Register(b)
	r.Register(c)
	r.Register(off)

	cfg := &config.Config{Domain: "example.com"}
	p, err := New(cfg, Options{Registry: r})
	if err != nil {
		t.Fatal(err)
	}

	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("Run error: %v", err)
	}

	if a.calls.Load() != 1 {
		t.Errorf("a not called: %d", a.calls.Load())
	}
	if b.calls.Load() != 1 {
		t.Errorf("b not called")
	}
	if c.calls.Load() != 1 {
		t.Errorf("c not called")
	}
	if off.calls.Load() != 0 {
		t.Errorf("disabled module was called: %d", off.calls.Load())
	}
}

func TestPipeline_PhaseBarrier(t *testing.T) {
	// Phase B must see A's events before B's module runs.
	r := module.NewRegistry()

	var aDone atomic.Bool
	a := mkModule("producer", module.PhaseDiscovery, true)
	a.run = func(mctx module.Context) error {
		mctx.Bus.Publish(mctx.Ctx, eventbus.NewSubdomainDiscovered("test", "x.example.com", "p"))
		time.Sleep(30 * time.Millisecond)
		aDone.Store(true)
		return nil
	}

	var sawBefore atomic.Int32
	b := mkModule("consumer", module.PhaseEnrichment, true)
	b.run = func(mctx module.Context) error {
		if !aDone.Load() {
			sawBefore.Add(1)
		}
		return nil
	}
	r.Register(a)
	r.Register(b)

	p, err := New(&config.Config{Domain: "example.com"}, Options{Registry: r})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if sawBefore.Load() != 0 {
		t.Errorf("phase barrier broken: consumer ran while producer was still running (%d times)", sawBefore.Load())
	}
}

func TestPipeline_CollectsErrors(t *testing.T) {
	r := module.NewRegistry()
	good := mkModule("good", module.PhaseDiscovery, true)
	failA := mkModule("fail-a", module.PhaseDiscovery, true)
	failA.run = func(_ module.Context) error { return errors.New("boom-a") }
	failB := mkModule("fail-b", module.PhaseAnalysis, true)
	failB.run = func(_ module.Context) error { return errors.New("boom-b") }
	r.Register(good)
	r.Register(failA)
	r.Register(failB)

	p, _ := New(&config.Config{Domain: "example.com"}, Options{Registry: r})
	err := p.Run(context.Background())
	if err == nil {
		t.Fatal("expected aggregated error")
	}
	if !contains(err.Error(), "boom-a") || !contains(err.Error(), "boom-b") {
		t.Errorf("aggregated error missing parts: %v", err)
	}
}

func TestPipeline_PanicIsContained(t *testing.T) {
	r := module.NewRegistry()
	panicker := mkModule("panicker", module.PhaseDiscovery, true)
	panicker.run = func(_ module.Context) error { panic("oops") }
	r.Register(panicker)
	r.Register(mkModule("normal", module.PhaseReporting, true))

	p, _ := New(&config.Config{Domain: "example.com"}, Options{Registry: r})
	err := p.Run(context.Background())
	if err == nil {
		t.Fatal("expected error from panic")
	}
	if !contains(err.Error(), "panicked") {
		t.Errorf("error doesn't mention panic: %v", err)
	}
}

func TestPipeline_RespectsCtxCancellation(t *testing.T) {
	r := module.NewRegistry()

	slow := mkModule("slow", module.PhaseDiscovery, true)
	var slowRan atomic.Bool
	slow.run = func(mctx module.Context) error {
		slowRan.Store(true)
		<-mctx.Ctx.Done()
		return mctx.Ctx.Err()
	}
	never := mkModule("never", module.PhaseAnalysis, true)
	var neverRan atomic.Bool
	never.run = func(_ module.Context) error {
		neverRan.Store(true)
		return nil
	}
	r.Register(slow)
	r.Register(never)

	p, _ := New(&config.Config{Domain: "example.com"}, Options{Registry: r})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	_ = p.Run(ctx)
	if !slowRan.Load() {
		t.Error("slow should have run")
	}
	// never is in phase after slow, and phase B starts only after A finishes.
	// Since slow exits when ctx is canceled, pipeline breaks out before
	// scheduling phase B. never must NOT run.
	if neverRan.Load() {
		t.Error("never should NOT have run after cancellation")
	}
}

func TestPipeline_PublishesScanEvents(t *testing.T) {
	r := module.NewRegistry()
	r.Register(mkModule("tiny", module.PhaseDiscovery, true))

	p, _ := New(&config.Config{Domain: "example.com"}, Options{Registry: r, Bus: eventbus.New(128)})

	started := make(chan struct{}, 1)
	completed := make(chan struct{}, 1)

	p.Bus().Subscribe(eventbus.EventScanStarted, func(_ context.Context, _ eventbus.Event) {
		select {
		case started <- struct{}{}:
		default:
		}
	})
	p.Bus().Subscribe(eventbus.EventScanCompleted, func(_ context.Context, _ eventbus.Event) {
		select {
		case completed <- struct{}{}:
		default:
		}
	})

	_ = p.Run(context.Background())

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("ScanStarted not fired")
	}
	select {
	case <-completed:
	case <-time.After(2 * time.Second):
		t.Fatal("ScanCompleted not fired")
	}
}

func TestPipeline_ModulesShareStore(t *testing.T) {
	r := module.NewRegistry()

	writer := mkModule("writer", module.PhaseDiscovery, true)
	writer.run = func(mctx module.Context) error {
		return mctx.Store.Upsert(mctx.Ctx, "a.example.com", func(h *store.Host) {
			h.IPs = []string{"1.2.3.4"}
		})
	}

	var readerSaw int
	var readerMu sync.Mutex
	reader := mkModule("reader", module.PhaseReporting, true)
	reader.run = func(mctx module.Context) error {
		readerMu.Lock()
		defer readerMu.Unlock()
		readerSaw = mctx.Store.Count(mctx.Ctx)
		return nil
	}

	r.Register(writer)
	r.Register(reader)

	p, _ := New(&config.Config{Domain: "example.com"}, Options{Registry: r})
	if err := p.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	readerMu.Lock()
	defer readerMu.Unlock()
	if readerSaw != 1 {
		t.Errorf("reader saw %d hosts, want 1", readerSaw)
	}
}

func TestPipeline_RejectsNilConfig(t *testing.T) {
	_, err := New(nil, Options{})
	if err == nil {
		t.Error("expected error for nil config")
	}
}

func TestPipeline_EmptyRegistry_Errors(t *testing.T) {
	r := module.NewRegistry() // empty
	p, _ := New(&config.Config{Domain: "example.com"}, Options{Registry: r})
	if err := p.Run(context.Background()); err == nil {
		t.Error("expected error when no modules selected")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
