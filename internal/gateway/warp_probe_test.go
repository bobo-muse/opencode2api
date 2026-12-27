package gateway

import (
	"net/http"
	"testing"
)

func TestIsLoopbackRequest(t *testing.T) {
	cases := []struct {
		remote string
		want   bool
	}{
		{"127.0.0.1:1234", true},
		{"[::1]:1234", true},
		{"192.168.1.10:1234", false},
		{"203.0.113.7:1234", false},
		{"", false},
		{"not-an-address", false},
	}
	for _, tc := range cases {
		req := &http.Request{RemoteAddr: tc.remote, Header: http.Header{}}
		// A forwarded header must not vouch for a remote caller.
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		if got := isLoopbackRequest(req); got != tc.want {
			t.Errorf("isLoopbackRequest(%q) = %v, want %v", tc.remote, got, tc.want)
		}
	}
}
