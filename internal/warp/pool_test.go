package warp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// fakeFactory hands out exits on distinct /64 egress blocks, optionally
// blocking or failing per call, so pool rotation can be tested without
// registering real WARP tunnels.
type fakeFactory struct {
	mu      sync.Mutex
	calls   int
	block   chan struct{} // when set, calls after the first wait on it
	failAt  map[int]error
	created []*exit
}

func (f *fakeFactory) create(ctx context.Context) (*exit, error) {
	f.mu.Lock()
	f.calls++
	call := f.calls
	block := f.block
	f.mu.Unlock()
	if call > 1 && block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failAt[call]; err != nil {
		return nil, err
	}
	e := &exit{
		id:     fmt.Sprintf("exit-%d", call),
		egress: netip.MustParseAddr(fmt.Sprintf("2a09:bac5:%x::1", call)),
		stack:  StackIPv6,
	}
	f.created = append(f.created, e)
	return e, nil
}

func newFakePool(t *testing.T, size int, factory *fakeFactory) *Pool {
	t.Helper()
	pool, err := newPool(context.Background(), nil, size, factory.create)
	if err != nil {
		t.Fatalf("newPool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Penalizing the last exit must not drop Active to zero while its
// replacement is still registering: that artificial zero is what flapped
// healthz to 503 during warmup.
func TestPenalizeLastExitKeepsRingUntilReplacement(t *testing.T) {
	factory := &fakeFactory{block: make(chan struct{})}
	pool := newFakePool(t, 1, factory)

	lease, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	pool.Report(lease, http.StatusTooManyRequests, nil)
	lease.Release()

	snapshot := pool.Snapshot()
	if snapshot.Active != 1 || snapshot.Usable != 0 || snapshot.Replacing != 1 {
		t.Fatalf("during replacement: active=%d usable=%d replacing=%d, want 1/0/1",
			snapshot.Active, snapshot.Usable, snapshot.Replacing)
	}
	if snapshot.NoUsableFor <= 0 {
		t.Fatalf("NoUsableFor = %v, want > 0 while no usable exit", snapshot.NoUsableFor)
	}

	// Acquire must not hand out the penalized exit while it waits.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := pool.Acquire(ctx); err == nil {
		t.Fatal("Acquire handed out the penalized exit")
	}

	close(factory.block)
	waitFor(t, "replacement to land", func() bool {
		s := pool.Snapshot()
		return s.Active == 1 && s.Usable == 1 && s.Replacing == 0
	})
	if got := pool.Snapshot().NoUsableFor; got != 0 {
		t.Fatalf("NoUsableFor = %v after replacement, want 0", got)
	}
}

// When replacement registration fails and the penalized exit is all the ring
// has, it is restored rather than leaving the pool empty.
func TestPenalizeRestoresLastExitWhenReplacementFails(t *testing.T) {
	factory := &fakeFactory{failAt: map[int]error{2: errDuplicateEgress}}
	pool := newFakePool(t, 1, factory)

	lease, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	pool.Report(lease, http.StatusTooManyRequests, nil)
	lease.Release()

	waitFor(t, "restore after failed replacement", func() bool {
		s := pool.Snapshot()
		return s.Active == 1 && s.Usable == 1 && s.Replacing == 0
	})
}

// A probe lease lives outside the ring: a 429 cools only the probed egress
// and leaves active exits untouched; a success promotes the probed exit.
func TestProbeLeaseSettlesOutsideRing(t *testing.T) {
	factory := &fakeFactory{}
	pool := newFakePool(t, 2, factory)
	// Let preload refill settle so ring size is stable.
	waitFor(t, "preload refill", func() bool { return pool.Snapshot().Active == 2 })
	before := pool.Snapshot()

	probe, err := pool.AcquireProbe(context.Background())
	if err != nil {
		t.Fatalf("AcquireProbe: %v", err)
	}
	if got := pool.Snapshot().Active; got != before.Active {
		t.Fatalf("probe entered ring before verdict: active=%d want %d", got, before.Active)
	}
	if pool.ReportProbe(probe, http.StatusTooManyRequests, nil, 0) {
		t.Fatal("429 probe reported promoted")
	}
	probe.Release()
	after := pool.Snapshot()
	if after.Active != before.Active || after.Usable != before.Usable {
		t.Fatalf("429 probe disturbed ring: before %+v after %+v", before, after)
	}
	if after.Cooling != before.Cooling+1 {
		t.Fatalf("probed egress not cooled: cooling %d -> %d", before.Cooling, after.Cooling)
	}

	probe, err = pool.AcquireProbe(context.Background())
	if err != nil {
		t.Fatalf("AcquireProbe 2: %v", err)
	}
	// Ring is full (size 2, both usable): verified surplus retires.
	if pool.ReportProbe(probe, http.StatusOK, nil, 0) {
		t.Fatal("surplus verified probe promoted into a full ring")
	}
	probe.Release()
	if got := pool.Snapshot().Active; got != 2 {
		t.Fatalf("active=%d after surplus probe, want 2", got)
	}
}

// A verified probe takes a penalized exit's slot when the ring is full.
func TestProbePromotesOverPenalizedExit(t *testing.T) {
	factory := &fakeFactory{block: make(chan struct{})}
	pool := newFakePool(t, 1, factory)

	lease, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	pool.Report(lease, http.StatusTooManyRequests, nil)
	lease.Release()
	if s := pool.Snapshot(); s.Usable != 0 || s.Replacing != 1 {
		t.Fatalf("setup: usable=%d replacing=%d, want 0/1", s.Usable, s.Replacing)
	}

	// Unblock registrations; the background replacement and the probe race,
	// but either way the ring must end with exactly one usable exit and the
	// penalized original must be gone.
	close(factory.block)
	probe, err := pool.AcquireProbe(context.Background())
	if err != nil {
		t.Fatalf("AcquireProbe: %v", err)
	}
	pool.ReportProbe(probe, http.StatusOK, nil, 0)
	probe.Release()

	waitFor(t, "ring to settle usable", func() bool {
		s := pool.Snapshot()
		return s.Active == 1 && s.Usable == 1 && s.Replacing == 0
	})
}

func TestAcquireProbeClosedPool(t *testing.T) {
	factory := &fakeFactory{}
	pool, err := newPool(context.Background(), nil, 1, factory.create)
	if err != nil {
		t.Fatalf("newPool: %v", err)
	}
	pool.Close()
	if _, err := pool.AcquireProbe(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("AcquireProbe on closed pool: err=%v want ErrClosed", err)
	}
}
