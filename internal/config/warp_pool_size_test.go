package config

import "testing"

// Ken 2026-12-29: per-IP pool size keeps the original 1-32 range; the
// total pool_size ceiling only rises above 32 when a per-IP cap is set.
func TestWarpPoolSizeValidation(t *testing.T) {
	cases := []struct {
		name    string
		pool    int
		perIP   int
		wantErr bool
	}{
		{"legacy default", 2, 0, false},
		{"legacy max", 32, 0, false},
		{"legacy over max", 33, 0, true},
		{"per-ip max", 32, 32, false},
		{"per-ip over max", 32, 33, true},
		{"per-ip negative", 32, -1, true},
		{"total raised with per-ip", 512, 4, false},
		{"total over raised max", 513, 4, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := WarpConfig{PoolSize: tc.pool, PerIPPoolSize: tc.perIP, Stack: "ipv6"}
			err := cfg.Normalize()
			if tc.wantErr && err == nil {
				t.Fatalf("Normalize(pool=%d perIP=%d) succeeded, want error", tc.pool, tc.perIP)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Normalize(pool=%d perIP=%d): %v", tc.pool, tc.perIP, err)
			}
		})
	}
}
