package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"context"

	"opencode2api/internal/config"
	"opencode2api/internal/httpx"
	"opencode2api/internal/identity"
	"opencode2api/internal/models"
	wire "opencode2api/internal/protocol"
	"opencode2api/internal/telemetry"
)

// warpProbeRequest is the body of POST /internal/warp/probe. Model defaults
// to the first free model the catalog exposes.
type warpProbeRequest struct {
	Model string `json:"model"`
}

// warpProbeResponse reports one dedicated probe: the upstream status the
// freshly registered exit got, whether it was promoted into the ring, and
// the ring state after settling. Status 0 means no HTTP response (see
// Error); the probed exit was retired either way unless Promoted.
type warpProbeResponse struct {
	Status    int    `json:"status"`
	Promoted  bool   `json:"promoted"`
	Egress    string `json:"egress,omitempty"`
	Error     string `json:"error,omitempty"`
	Active    int    `json:"active"`
	Usable    int    `json:"usable"`
	Replacing int    `json:"replacing"`
	Cooling   int    `json:"cooling"`
}

// handleWarpProbe is the dedicated warmup channel: it registers a brand-new
// WARP exit, sends one minimal free-model request through that exit only,
// and settles it into the pool (promoted on success, cooled and retired on
// 403/429). Active exits are never drawn, penalized or rotated by a probe,
// so warming the pool up cannot kick the last usable exit out from under
// live traffic — the failure mode of probing through the normal inference
// route, where every warmup 429 rotated an active exit and flapped healthz.
//
// The route sits behind the usual server-key authentication and additionally
// only answers loopback callers: it spends upstream quota and registers
// exits, so it must never become a public free channel even on a deployment
// whose server key leaks.
func (g *Gateway) handleWarpProbe(w http.ResponseWriter, r *http.Request) {
	if meta := telemetry.MetaFromRequest(r); meta != nil {
		meta.Source = "warmup"
	}
	g.logger.Info("warp warmup probe", "component", "warp", "event", "warmup_probe", "source", "warmup")
	if !isLoopbackRequest(r) {
		wire.WriteError(w, wire.Chat, http.StatusForbidden, "warp probe is loopback-only", "forbidden", "")
		return
	}
	if g.warp == nil {
		wire.WriteError(w, wire.Chat, http.StatusServiceUnavailable, "WARP is not enabled", "warp_unavailable", "")
		return
	}
	var request warpProbeRequest
	if r.Body != nil {
		// An empty or malformed body just means "default model".
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&request)
	}
	model := request.Model
	if model == "" {
		model = g.firstFreeModel()
	}
	if model == "" || !g.catalog.IsFreeModel(model) {
		wire.WriteError(w, wire.Chat, http.StatusBadRequest, "no free model available to probe with", "invalid_request_error", "")
		return
	}
	protocol := wire.Chat
	diagnostic := g.catalog.Diagnostic(model, wire.Chat, g.zenNodes.Len() > 0, false, g.cfg.Anonymous)
	if native, ok := diagnostic.NativeProtocols[config.TierZen]; ok && native != "" {
		protocol = native
	}
	baseURL := g.anonymousUpstreams()[0]
	payload, err := probePayload(model, protocol, "", models.IsV1Upstream(baseURL), g.cfg.Upstream.PromptEnvironment)
	if err != nil {
		wire.WriteError(w, wire.Chat, http.StatusInternalServerError, "probe payload failed", "api_error", "")
		return
	}
	ids := probeRequestIDs()
	ids.Request = identity.RandomID("req", 16)
	ctx := r.Context()
	req, err := upstreamRequest(ctx, baseURL, protocol, payload, ids, anonymousZenKey)
	if err != nil {
		wire.WriteError(w, wire.Chat, http.StatusInternalServerError, "probe request failed", "api_error", "")
		return
	}
	resp, egress, promoted, err := g.doWARPProbeAttempt(ctx, req, baseURL, model)
	result := warpProbeResponse{Egress: egress, Promoted: promoted}
	if err != nil {
		result.Error = err.Error()
		if errors.Is(err, errWARPUnavailable) {
			// Registration itself failed (duplicate egress supply, rate
			// limit): no exit was verified and the ring is untouched.
			result.Error = "warp_probe_unavailable"
		}
	} else {
		result.Status = resp.StatusCode
		httpx.DrainAndClose(resp.Body)
	}
	snapshot := g.warp.Snapshot()
	result.Active, result.Usable = snapshot.Active, snapshot.Usable
	result.Replacing, result.Cooling = snapshot.Replacing, snapshot.Cooling
	httpx.WriteJSON(w, http.StatusOK, result)
}

// firstFreeModel returns any free model the catalog currently exposes, for
// probes that do not name one.
func (g *Gateway) firstFreeModel() string {
	routes, _ := g.availableModels()
	for _, route := range routes {
		if g.catalog.IsFreeModel(route.ID) {
			return route.ID
		}
	}
	return ""
}

// isLoopbackRequest reports whether the caller is on this host. RemoteAddr
// is the TCP peer; forwarded headers are deliberately not consulted, since
// the whole point is that a proxy in front must not be able to vouch for a
// remote caller.
func isLoopbackRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// doWARPProbeAttempt is doWARPAttempt on a dedicated probe lease: the
// request leaves through a freshly registered exit that is not in the ring,
// and the outcome settles that exit (promote on success, cool+retire on
// 403/429, retire on transport error) without touching active exits. The
// response body is the caller's to drain; the lease is already settled and
// released by the time this returns, so the body is detached from it.
func (g *Gateway) doWARPProbeAttempt(ctx context.Context, req *http.Request, baseURL, model string) (*http.Response, string, bool, error) {
	lease, err := g.warp.AcquireProbe(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", false, ctx.Err()
		}
		return nil, "", false, errWARPUnavailable
	}
	egress := lease.EgressKey()
	owned, err := g.newWarpLease(lease, g.warpUsesBun(baseURL, model))
	if err != nil {
		g.warp.FailProbe(lease, "probe client setup failed")
		lease.Release()
		return nil, egress, false, errWARPUnavailable
	}
	defer owned.close()
	resp, err := doInferenceAttempt(owned.client(), req, 0, g.attemptTimeout)
	if err != nil {
		if ctx.Err() == nil {
			g.warp.FailProbe(lease, warpFailReason(err))
		} else {
			g.warp.FailProbe(lease, "probe canceled")
		}
		return nil, egress, false, err
	}
	var body []byte
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		body = peekResponseBody(resp)
	}
	var retryAfter time.Duration
	if resp.StatusCode == http.StatusTooManyRequests {
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	promoted := g.warp.ReportProbe(lease, resp.StatusCode, body, retryAfter)
	return resp, egress, promoted, nil
}
