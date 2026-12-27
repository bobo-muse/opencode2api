package identity

import (
	"net/http"
	"sync"
	"time"
)

// Session rotation (fork addition): upstream rate limits can stick to a
// session id — the same egress answers 200 for one session and 429 for
// another. After sessionRotateThreshold consecutive 429s, the session is
// remapped to a fresh id for sessionRemapTTL; the client keeps sending
// its own id and never notices. Prompt cache goes cold once per remap.
const (
	sessionRotateThreshold = 3
	sessionRemapTTL        = 6 * time.Hour
)

type sessionState struct {
	consecutive429 int
	remapped       string
	remappedAt     time.Time
	// egresses that 429'd for this session: on rotation they are
	// unfrozen, since the 429 was the session's fault, not theirs.
	egresses []string
}

var sessionTracker = struct {
	sync.Mutex
	byID map[string]*sessionState
}{byID: map[string]*sessionState{}}

// RemapSession returns the upstream session id to use for session.
func RemapSession(session string) string {
	sessionTracker.Lock()
	defer sessionTracker.Unlock()
	current := session
	for range 8 {
		state := sessionTracker.byID[current]
		if state == nil || state.remapped == "" || time.Since(state.remappedAt) >= sessionRemapTTL {
			return current
		}
		current = state.remapped
	}
	return current
}

// RecordSessionResult feeds one upstream outcome into the tracker. The
// session passed is the client's derived id (before remapping is fine:
// remapped ids are tracked under their own entry too).
// RecordSessionResult returns egress blocks to unfreeze when this
// result triggered a rotation.
func RecordSessionResult(session string, status int, egresses []string) []string {
	if session == "" {
		return nil
	}
	sessionTracker.Lock()
	defer sessionTracker.Unlock()
	state := sessionTracker.byID[session]
	if state == nil {
		state = &sessionState{}
		sessionTracker.byID[session] = state
	}
	switch {
	case status == http.StatusTooManyRequests:
		state.consecutive429++
		state.egresses = append(state.egresses, egresses...)
		if state.consecutive429 >= sessionRotateThreshold && state.remapped == "" {
			state.remapped = CanonicalSessionID(RandomID("rotated", 16))
			state.remappedAt = time.Now()
			state.consecutive429 = 0
			unfreeze := state.egresses
			state.egresses = nil
			return unfreeze
		}
	case status >= 200 && status < 300:
		state.consecutive429 = 0
		state.egresses = nil
	}
	// Bound memory: drop stale entries opportunistically.
	if len(sessionTracker.byID) > 4096 {
		for id, s := range sessionTracker.byID {
			if s.remapped == "" && s.consecutive429 == 0 {
				delete(sessionTracker.byID, id)
			}
		}
	}
	return nil
}
