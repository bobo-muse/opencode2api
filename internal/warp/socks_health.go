package warp

import (
	"os"
	"strings"
	"sync"
	"time"
)

// SOCKS health tracking (fork): a proxy whose UDP relay dial keeps
// failing is marked bad and skipped during exit creation. With
// auto-remove enabled it is also deleted from the socks file, so the
// Python free-socks refresher and the binary stay in sync.

const (
	socksFailThreshold = 3
	socksBadDuration   = 30 * time.Minute
)

type socksHealth struct {
	fails    int
	badUntil time.Time
}

var (
	socksHealthMu sync.Mutex
	socksHealths  = map[string]*socksHealth{}
)

// reportSocksResult records one relay dial outcome. It returns true
// when this failure newly marks the proxy bad.
func reportSocksResult(url string, ok bool) bool {
	if url == "" {
		return false
	}
	socksHealthMu.Lock()
	defer socksHealthMu.Unlock()
	h := socksHealths[url]
	if h == nil {
		h = &socksHealth{}
		socksHealths[url] = h
	}
	if ok {
		h.fails = 0
		h.badUntil = time.Time{}
		return false
	}
	h.fails++
	if h.fails >= socksFailThreshold && time.Now().After(h.badUntil) {
		h.badUntil = time.Now().Add(socksBadDuration)
		return true
	}
	return false
}

func socksUsable(url string) bool {
	socksHealthMu.Lock()
	defer socksHealthMu.Unlock()
	h := socksHealths[url]
	return h == nil || time.Now().After(h.badUntil)
}

// removeSocksFromFile deletes url lines from the socks file atomically.
func removeSocksFromFile(path, url string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var keep []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == url {
			continue
		}
		keep = append(keep, line)
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, []byte(strings.Join(keep, "\n")), 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}
