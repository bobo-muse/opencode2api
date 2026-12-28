package warp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
)

// Per-IP cap (Ken 2026-12-29): sources at their cap are skipped, the
// direct lane shares the same cap, and when every source is full the
// pool refuses to grow even if the total ceiling has room.
func TestPerIPPoolSizeSkipsFullSources(t *testing.T) {
	sources := []string{"socks5://a:1", "socks5://b:2", "direct"}
	const perIP = 2
	pick := func(counts map[string]int) (string, bool) {
		for _, src := range sources {
			if counts[src] < perIP {
				return src, true
			}
		}
		return "", false
	}
	calls := 0
	create := func(_ context.Context, source string) (*exit, error) {
		calls++
		return &exit{
			id:     fmt.Sprintf("exit-%d", calls),
			source: source,
			egress: netip.MustParseAddr(fmt.Sprintf("2a09:bac5:%x::1", calls)),
			stack:  StackIPv6,
		}, nil
	}
	// Total ceiling 512, but 3 sources x perIP 2 = 6 exits max.
	pool, err := newPoolEx(context.Background(), nil, 512, perIP, pick, create)
	if err != nil {
		t.Fatalf("newPoolEx: %v", err)
	}
	t.Cleanup(pool.Close)
	waitFor(t, "pool to fill to per-IP capacity", func() bool {
		return pool.Snapshot().Active >= 6
	})
	counts := map[string]int{}
	pool.mu.Lock()
	for _, e := range pool.active {
		counts[e.source]++
	}
	pool.mu.Unlock()
	for _, src := range sources {
		if counts[src] != perIP {
			t.Fatalf("source %s holds %d exits, want cap %d (all: %v)", src, counts[src], perIP, counts)
		}
	}
	if _, err := pool.createExit(context.Background()); !errors.Is(err, errPerIPFull) {
		t.Fatalf("createExit past per-IP capacity: err = %v, want errPerIPFull", err)
	}
}

// Total ceiling still binds when per-IP capacity is larger.
func TestTotalPoolSizeCeiling(t *testing.T) {
	factory := &fakeFactory{}
	pool := newFakePool(t, 3, factory)
	waitFor(t, "pool to reach total ceiling", func() bool {
		return pool.Snapshot().Active >= 3
	})
	pool.mu.Lock()
	pool.inflight = 100
	want := pool.desiredLocked()
	pool.mu.Unlock()
	if want != 3 {
		t.Fatalf("desiredLocked with huge demand = %d, want total ceiling 3", want)
	}
}
