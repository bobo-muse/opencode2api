package identity

import "testing"

func TestRotateAfterConsecutive400(t *testing.T) {
	session := "test-400-rotate"
	for i := 0; i < sessionRotateThreshold-1; i++ {
		if _, rotated := RecordSessionResult(session, 400, nil); rotated != 0 {
			t.Fatalf("rotated early at %d", i+1)
		}
	}
	if _, rotated := RecordSessionResult(session, 400, nil); rotated != 400 {
		t.Fatalf("expected rotation on 400, got %d", rotated)
	}
	if RemapSession(session) == session {
		t.Fatal("session not remapped after rotation")
	}
}

func TestSuccessResets400Counter(t *testing.T) {
	session := "test-400-reset"
	RecordSessionResult(session, 400, nil)
	RecordSessionResult(session, 400, nil)
	RecordSessionResult(session, 200, nil)
	RecordSessionResult(session, 400, nil)
	if _, rotated := RecordSessionResult(session, 400, nil); rotated != 0 {
		t.Fatal("rotated despite success reset")
	}
}

func TestRotateAfterConsecutive429StillWorks(t *testing.T) {
	session := "test-429-rotate"
	var unfreeze []string
	var rotated int
	for i := 0; i < sessionRotateThreshold; i++ {
		unfreeze, rotated = RecordSessionResult(session, 429, []string{"egress-a"})
	}
	if rotated != 429 || len(unfreeze) != sessionRotateThreshold {
		t.Fatalf("rotated=%d unfreeze=%v", rotated, unfreeze)
	}
}
