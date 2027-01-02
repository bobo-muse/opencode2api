package gateway

import (
	"strings"
	"testing"
)

func TestUnavailableDescriptionUsesCustomPool(t *testing.T) {
	custom := "Operator supplied wording: this tool cannot be used."
	for i := 0; i < 20; i++ {
		if got := unavailableDescription([]string{"", custom, ""}); got != custom {
			t.Fatalf("unavailableDescription() = %q, want %q", got, custom)
		}
	}
}

func TestUnavailableDescriptionEmptyPoolFallsBackToBuiltin(t *testing.T) {
	for i := 0; i < 50; i++ {
		got := unavailableDescription([]string{"", ""})
		if !strings.Contains(strings.ToLower(got), "unavailable") {
			t.Fatalf("built-in description %q does not mention unavailable", got)
		}
		if got == "Not available. Never call this tool." {
			t.Fatalf("built-in description equals flagged sentence")
		}
	}
}

func TestBuiltinUnavailableDescriptions(t *testing.T) {
	if len(unavailableDescriptions) != 8 {
		t.Fatalf("built-in pool has %d entries, want 8", len(unavailableDescriptions))
	}
	seen := make(map[string]bool, len(unavailableDescriptions))
	for _, description := range unavailableDescriptions {
		if !strings.Contains(strings.ToLower(description), "unavailable") {
			t.Errorf("built-in description %q does not explicitly say unavailable", description)
		}
		lower := strings.ToLower(description)
		if !strings.Contains(lower, "cannot be called") && !strings.Contains(lower, "will fail") && !strings.Contains(lower, "must not be called") && !strings.Contains(lower, "cannot be used") {
			t.Errorf("built-in description %q does not state it cannot be called or will fail", description)
		}
		if strings.Contains(lower, "client") {
			t.Errorf("built-in description %q tells the model to use client tools", description)
		}
		if description == "Not available. Never call this tool." {
			t.Errorf("built-in description equals flagged sentence")
		}
		if seen[description] {
			t.Errorf("duplicate built-in description %q", description)
		}
		seen[description] = true
	}
}
