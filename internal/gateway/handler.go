package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/budget"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/gateway/redact"
	"github.com/keylatch/keylatch/internal/gateway/route"
	"github.com/keylatch/keylatch/internal/gateway/staticbroker"
	"github.com/keylatch/keylatch/internal/gateway/substitution"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/registry"
)

// errorResponse is the machine-readable gateway error format.
// All 401/403/404 errors use this shape — value-free.
type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// writeError writes a JSON error response with code and message.
func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(errorResponse{Error: code, Message: message})
	_, _ = w.Write(b)
}

// gatewayHandler is the main request handler for /api/<provider>/<action> and /sdk/<...> routes.
//
// Handler flow (per plan §3):
//  1. Parse Authorization: Bearer <jwt>
//  2. Read X-Keylatch-FD-Nonce header (base64-decoded, 32 bytes if set)
//  3. token.Verify → t | 401 on failure
//  4. router.Match(method, path) → rt | 404
//  5. Check t.Capabilities ⊇ {rt.Capability} | 403
//     5b. LLM-session gate (from JWT claim, NOT from server env)
//  6. policy check — enforce.Decide on caller kind/provider/capability/
//     runtime; no policy denies | 403 on deny or unsatisfiable approval
//     6-budget. per-actor budget CheckAndRecord | 429 with value-free denial receipt
//     6a. substitution.CheckRequest | 400
//  7. vault.Get (canonical path for provider) → rootCredential
//  8. broker.Exchange → accessToken | 503 on ErrVaultLocked / ErrExchangeUnsupported
//  9. Build upstream request + inject auth
//  10. http.Client.Do(upstream) | 503 on transport error
//  11. redact.Headers + redact.Body
//  12. audit.Log(ActionGatewayCall, ...)
//  13. Write redacted response to client
func (s *Server) gatewayHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	outcome := audit.OutcomeError
	defer func() {
		if s.opts.Metrics == nil {
			return
		}
		switch outcome {
		case audit.OutcomeOK:
			s.opts.Metrics.GatewayRequestsOK.Add(1)
		case audit.OutcomeDenied:
			s.opts.Metrics.GatewayRequestsDenied.Add(1)
		default:
			s.opts.Metrics.GatewayRequestsError.Add(1)
		}
		s.opts.Metrics.GatewayLatencyTotalMs.Add(time.Since(start).Milliseconds())
	}()
	ctx := r.Context()

	// Only handle paths starting with /api/ or /sdk/.
	if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/sdk/") {
		writeError(w, http.StatusNotFound, "unsupported_by_keylatch_gateway", "path not found")
		outcome = audit.OutcomeDenied
		return
	}

	// Step 1: Parse Authorization: Bearer <jwt>.
	// SDKs send their key as Authorization: Bearer (openai) or x-api-key
	// (anthropic); the session token is accepted from either.
	jwtStr, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || jwtStr == "" {
		jwtStr = r.Header.Get("X-Api-Key")
	}
	if jwtStr == "" {
		writeError(w, http.StatusUnauthorized, "missing_token", "authorization token required")
		outcome = audit.OutcomeDenied
		return
	}

	// Step 2b: a route whose auth placement the gateway cannot honour fails
	// before the token is verified, so a bad template never spends a token use
	// and no credential is read or exchanged.
	if pre, matched := s.matchRoute(r); matched && !authPlacementSupported(pre.AuthPlacement.In) {
		writeError(w, http.StatusInternalServerError, "auth_placement_unsupported", "provider auth placement is not supported")
		s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeError, map[string]any{
			"error":    "auth_placement_unsupported",
			"provider": pre.Provider,
		})
		return
	}

	// Step 3: Verify JWT.
	t, err := token.Verify(jwtStr, r, s.opts.SigningKey, s.opts.TokenStorePath)
	if err != nil {
		code := "token_invalid"
		switch {
		case isErr(err, token.ErrTokenExpired):
			code = "token_expired"
		case isErr(err, token.ErrTokenRevoked):
			code = "token_revoked"
		case isErr(err, token.ErrTokenExhausted):
			code = "token_exhausted"
		case isErr(err, token.ErrFDNonceMismatch):
			code = "fd_nonce_mismatch"
		}
		writeError(w, http.StatusUnauthorized, code, "token verification failed")
		s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
			"error": code,
		})
		outcome = audit.OutcomeDenied
		return
	}

	// Step 4: Route match.
	rt, ok := s.router.Match(r.Method, r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "unsupported_by_keylatch_gateway", "no gateway route for this provider/action")
		outcome = audit.OutcomeDenied
		return
	}

	// Step 4b: routes that create, read or list provider credentials are
	// never forwarded, whatever the token allows.
	if registry.RouteDenied(rt.DenyRoutes, rt.Method, rt.UpstreamPath) {
		writeError(w, http.StatusForbidden, "route_denied", "this provider route is denied by its template")
		s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
			"error":    "route_denied",
			"provider": rt.Provider,
		})
		outcome = audit.OutcomeDenied
		return
	}

	// Step 5: Capability check.
	if !token.HasCapability(t, rt.Capability) {
		writeError(w, http.StatusForbidden, "capability_mismatch", "token does not have required capability")
		s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
			"error":      "capability_mismatch",
			"capability": rt.Capability,
		})
		outcome = audit.OutcomeDenied
		return
	}

	// Step 5b: LLM-session gate (from JWT claim, NEVER from server env).
	if t.LLMSession {
		// Block read-class capabilities.
		if token.IsReadClassCap(rt.Capability) {
			writeError(w, http.StatusForbidden, "llm_session_read_blocked", "read-class capabilities blocked in LLM session")
			s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
				"error": "llm_session_read_blocked",
			})
			outcome = audit.OutcomeDenied
			return
		}
		// Block routes with LLMSessionDeny.
		if rt.LLMSessionDeny {
			writeError(w, http.StatusForbidden, "llm_session_deny", "this action is denied in LLM sessions")
			s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
				"error": "llm_session_deny",
			})
			outcome = audit.OutcomeDenied
			return
		}
		// A token carrying an approval root in an LLM session requires
		// two-person approval. token.Mint now rejects any hardware approval
		// claim outright, so ApprovalRootHMAC is never set on a minted token;
		// this check is retained as defense in depth.
		if t.ApprovalRootHMAC != "" && !t.TwoPerson {
			writeError(w, http.StatusForbidden, "llm_session_requires_two_person_approval",
				"an approval root in an LLM session requires two-person approval")
			s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
				"error": "llm_session_requires_two_person_approval",
			})
			outcome = audit.OutcomeDenied
			return
		}
	}

	// Step 6: Policy check.
	//
	// The same enforce.Decide the CLI asks decides here, sourced only from
	// the JWT-verified token and the route — never from client-supplied
	// headers. With no policy at all the request is denied.
	//
	// ApprovalRequired decisions (rule.Approval or rule.ApprovalRootReq) are
	// treated as denied here: the gateway request path is a single
	// synchronous HTTP round-trip with no mechanism to solicit or await an
	// out-of-band approval mid-request. Denying with a distinct error code
	// is the honest behavior for this call site — silently allowing would
	// defeat the rule, and blocking the request would just be a hang.
	var decision enforce.Decision
	{
		policyRuntime := string(policy.RuntimeGateway)
		decision = s.decider().Decide(ctx, enforce.Request{
			Actor:      t.Actor,
			Connection: rt.Provider,
			Action:     rt.Capability,
			Runtime:    policyRuntime,
			Caller:     tokenCaller(t),
		})
		policyResult := "allow"
		if !decision.Allow {
			policyResult = "deny"
		} else if decision.ApprovalRequired {
			policyResult = "approval_required"
		}
		if decision.RuleID != "" {
			policyResult += ":rule:" + decision.RuleID
		}
		if !decision.Allow || decision.ApprovalRequired {
			code := "policy_denied"
			msg := "request denied by policy"
			if decision.Reason != "" {
				msg += ": " + decision.Reason
			}
			if decision.ApprovalRequired {
				code = "policy_approval_required"
				msg = "policy requires approval that cannot be satisfied at the gateway"
			}
			writeError(w, http.StatusForbidden, code, msg)
			s.logAudit(ctx, audit.ActionPolicyCheck, audit.OutcomeDenied, map[string]any{
				"policy_id": decision.RuleID,
				"result":    policyResult,
			})
			outcome = audit.OutcomeDenied
			return
		}
		s.logAudit(ctx, audit.ActionPolicyCheck, audit.OutcomeOK, map[string]any{
			"policy_id": decision.RuleID,
			"result":    policyResult,
		})
	}

	// Step 6-budget: request budgets. CheckAndRecord is atomic (no TOCTOU
	// between check and record) and counts one request against every limit
	// that applies, or none; the actor comes from the verified JWT claim,
	// never from a client-controlled header. A denial returns a value-free
	// receipt with an HMAC'd actor ID and says when to retry.
	if s.budget != nil {
		if limits := s.budgetLimits(t.Actor, rt.Provider, decision); len(limits) > 0 {
			if budgetErr := s.budget.CheckAndRecord(ctx, limits...); budgetErr != nil {
				var exceeded *budget.ExceededError
				if !errors.As(budgetErr, &exceeded) {
					writeError(w, http.StatusServiceUnavailable, "budget_unavailable", "request budgets cannot be checked, so the request is refused")
					s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
						"error":      "budget_unavailable",
						"capability": rt.Capability,
					})
					outcome = audit.OutcomeDenied
					return
				}
				actorHMAC := budget.HashActor(s.actorHashKey, t.Actor)
				window := windowString(exceeded.Limit.Window)
				receipt := budget.BudgetDenialReceipt{
					ActorHMAC:         actorHMAC,
					Capability:        rt.Capability,
					LimitType:         "request_budget",
					Limit:             exceeded.Limit.Max,
					Window:            window,
					RetryAfterSeconds: int(exceeded.RetryAfter / time.Second),
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", retryAfterHeader(exceeded.RetryAfter))
				w.WriteHeader(http.StatusTooManyRequests)
				rb, _ := json.Marshal(receipt)
				_, _ = w.Write(rb)
				s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
					"error":      "budget_exceeded",
					"capability": rt.Capability,
					"actor_hmac": actorHMAC,
					"connection": rt.Provider,
					"limit":      exceeded.Limit.Max,
					"window":     window,
				})
				outcome = audit.OutcomeDenied
				return
			}
		}
	}

	// Step 6-SSRF: SSRF gate. Validate the route-resolved upstream
	// host against the provider allowlist and IP deny-ranges before any
	// outbound request. Pure HTTP middleware cannot do this because the
	// provider ID and upstream host are only known after router.Match() above.
	if s.ssrfGate != nil {
		ips, err := s.ssrfGate.Resolve(rt.Provider, rt.UpstreamHost)
		if err != nil {
			writeError(w, http.StatusForbidden, "ssrf_blocked", "upstream host rejected by SSRF gate")
			s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeDenied, map[string]any{
				"error":    "ssrf_blocked",
				"provider": rt.Provider,
			})
			outcome = audit.OutcomeDenied
			return
		}
		// The upstream connection goes to the addresses just checked, not to
		// whatever the name resolves to at dial time.
		ctx = withPinnedIPs(ctx, rt.UpstreamHost, ips)
	}

	// Remove the Keylatch Authorization header before substitution checks run
	// so that substitution.CheckRequest does not see the session JWT as a
	// provider API key substitution attempt. The JWT has already been verified
	// and consumed above; it must not be forwarded to the upstream.
	r.Header.Del("Authorization")
	r.Header.Del("X-Api-Key")

	// Step 6a: Substitution prevention.
	if kind, subErr := substitution.CheckRequest(r, rt.UpstreamHost, rt.AllowedParams, false); subErr != nil {
		writeError(w, http.StatusBadRequest, "substitution_blocked", "substitution attempt detected")
		s.logAudit(ctx, audit.ActionSubstitutionBlocked, audit.OutcomeDenied, map[string]any{
			"kind": kind,
		})
		outcome = audit.OutcomeDenied
		return
	}

	// Step 7: Read body (size-limited to default max).
	bodyLimit := rt.MaxBodyBytes
	if s.opts.MaxBody > 0 {
		bodyLimit = s.opts.MaxBody
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "body_read_error", "failed to read request body")
		return
	}
	if int64(len(body)) > bodyLimit {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds maximum size")
		return
	}

	// Step 7: vault.Get — read root credential from vault.
	//
	// Audit: vault.Get is value-bearing. Guard coverage:
	//   (a) The caller must hold a valid gateway JWT (verified in step 3). The JWT
	//       is only minted by DispatchRunner.Run after it has passed the CLI-level
	//       LLM session guard (GuardRuntime). LLM sessions receive gateway
	//       tokens; the JWT's LLMSession=true flag further restricts which routes
	//       the token can reach (step 5b). In an LLM session, read-class and
	//       LLMSessionDeny routes are blocked before vault.Get is called (steps 5b).
	//   (b) Even when vault.Get succeeds, the root credential bytes are exchanged
	//       for a broker access token (step 8) and then zeroed (deferred below).
	//       The raw credential never reaches the child process or the HTTP response.
	//
	// This call site is guarded by the JWT cap check and LLM-session route
	// restrictions. No additional guard is required here.
	//
	// Inject audit emitter so vault.Get can emit ActionRead events.
	switch {
	case s.opts.AuditLogger != nil:
		ctx = audit.WithEmitter(ctx, audit.AsEmitter(s.opts.AuditLogger))
	case s.opts.NoAudit:
		ctx = audit.WithEmitter(ctx, audit.Discard{})
	}
	var rootCredential []byte
	if rt.SecretRef != "" && s.vault == nil {
		// Fail closed: forwarding a credentialed route without its credential
		// would send an unauthenticated request upstream.
		writeError(w, http.StatusServiceUnavailable, "vault_not_configured", "gateway has no vault configured")
		return
	}
	if s.vault != nil && rt.SecretRef != "" {
		var vaultErr error
		rootCredential, _, vaultErr = s.vault.Get(ctx, rt.SecretRef)
		if vaultErr != nil {
			if errors.Is(vaultErr, backend.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "credential_not_found", "no credential for route")
				outcome = audit.OutcomeDenied
				return
			}
			writeError(w, http.StatusServiceUnavailable, "vault_error", "vault unavailable")
			if s.opts.Metrics != nil {
				s.opts.Metrics.VaultErrorsTotal.Add(1)
			}
			return
		}
	}
	// Routes without a SecretRef carry no credential; rootCredential stays nil.
	// rootCredential is zeroed in the single defer below — do not add a second defer here.

	// Step 8: Exchange credential via broker.
	accessToken, err := s.broker.Exchange(ctx, staticbroker.ExchangeSpec{
		Strategy:       string(rt.ExchangeStrategy),
		RootCredential: rootCredential,
		Actor:          t.Actor,
		Capability:     rt.Capability,
		TTL:            1 * time.Hour,
	})
	if err != nil {
		if isErr(err, staticbroker.ErrVaultLocked) {
			writeError(w, http.StatusServiceUnavailable, "vault_locked", "vault is locked")
			return
		}
		if isErr(err, staticbroker.ErrExchangeUnsupported) {
			// Never fallback; documented remediation.
			writeError(w, http.StatusServiceUnavailable, "exchange_unsupported",
				"exchange strategy not supported. Remediation: use static_gateway_only.")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "exchange_error", "credential exchange failed")
		return
	}
	// Zero root credential bytes after use.
	defer func() {
		for i := range rootCredential {
			rootCredential[i] = 0
		}
		accessToken.Zero()
	}()

	// Step 9: Build upstream request.
	var target string
	if rt.Custom != nil {
		// Custom secrets forward the caller's query; any credential-shaped
		// parameter was already refused by substitution.CheckRequest.
		var urlErr error
		target, urlErr = customUpstreamURL(rt, r.URL.RawQuery)
		if urlErr != nil {
			writeError(w, http.StatusBadRequest, "upstream_url_rejected", "request path is not allowed for this secret")
			return
		}
	} else {
		target = (&url.URL{Scheme: "https", Host: rt.UpstreamHost, Path: rt.UpstreamPath}).String()
	}
	upstreamMethod := rt.Method
	if upstreamMethod == "" {
		upstreamMethod = "POST"
	}
	upstreamCtx, cancelUpstream := context.WithCancel(ctx)
	defer cancelUpstream()
	upstreamReq, err := http.NewRequestWithContext(upstreamCtx, upstreamMethod, target, strings.NewReader(string(body))) //nolint:gosec // G704: the host is the SSRF-gate-validated UpstreamHost
	if err != nil {
		writeError(w, http.StatusInternalServerError, "upstream_build_error", "failed to build upstream request")
		return
	}

	copyForwardedHeaders(upstreamReq.Header, r.Header, rt.ForwardHeaders)

	// Inject auth per AuthPlacement.
	if err := injectAuth(upstreamReq, rt.AuthPlacement, accessToken.Value); err != nil {
		writeError(w, http.StatusInternalServerError, "auth_placement_unsupported", "provider auth placement is not supported")
		return
	}

	// Step 10: Execute upstream request using the pre-built per-provider client.
	// Lookup by provider to reuse TLS sessions and connection pool (gap P1).
	client := s.httpClients[rt.Provider]
	if client == nil {
		client = s.defaultHTTPClient
	}
	if rt.Custom != nil {
		// A redirect would carry the injected credential to whatever origin the
		// upstream names; hand the 3xx back to the caller instead of following it.
		noRedirect := *client
		noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &noRedirect
	}
	resp, err := client.Do(upstreamReq) //nolint:gosec // G704: upstreamReq URL was built from SSRF-gate-validated host above
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "upstream_error", "upstream request failed")
		s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeError, map[string]any{
			"provider": rt.Provider,
		})
		return
	}
	defer resp.Body.Close()

	var scrub *credentialScrubber
	if rt.Custom != nil {
		scrub = newCredentialScrubber(rt.AuthPlacement, accessToken.Value)
	}

	// Step 11: Redact response headers.
	// Leakage reduction only, not a primary security control.
	redactedHeaders := redact.Headers(resp.Header)
	for _, h := range responseHeadersDroppedAfterDecode {
		redactedHeaders.Del(h)
	}
	if scrub != nil {
		scrub.headers(redactedHeaders)
	}

	// Event streams and newline-delimited JSON are relayed frame by frame;
	// every other response is read whole.
	if kind := streamKindOf(resp, rt); kind != streamNone {
		// Response headers were scrubbed above only on custom routes. The body
		// of a stream is checked for the injected credential on every route,
		// so the scrubber is built here for the routes that have none yet.
		if scrub == nil {
			scrub = newCredentialScrubber(rt.AuthPlacement, accessToken.Value)
		}
		var abort bool
		outcome, abort = s.streamResponse(w, ctx, cancelUpstream, resp, rt, scrub, redactedHeaders, kind, start)
		if abort {
			// Headers are out: end the connection so the caller sees a
			// truncated stream as an error, not as a complete one.
			panic(http.ErrAbortHandler)
		}
		return
	}

	respBody, err := readUpstreamBody(resp, rt.MaxBodyBytes, rt.Custom != nil)
	if errors.Is(err, errUnsupportedEncoding) {
		writeError(w, http.StatusBadGateway, "upstream_encoding_unsupported", "upstream response uses a content encoding the gateway cannot redact")
		return
	}
	if errors.Is(err, errBodyTooLarge) {
		writeError(w, http.StatusBadGateway, "upstream_too_large", "upstream response exceeds the size limit")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream_read_error", "failed to read upstream response")
		return
	}

	if scrub != nil {
		respBody = scrub.bytes(respBody)
	}

	// Collect redaction patterns from route.
	var patterns []string
	for _, rule := range rt.Redaction {
		patterns = append(patterns, rule.Pattern)
	}

	redactedBody := redact.Body(rt.Provider, respBody, redact.MaskingProfile(rt.MaskingProfile), patterns)

	// Label untrusted content if applicable.
	if rt.UntrustedContentSource != "" {
		redactedBody = redact.LabelUntrustedContent(redactedBody, rt.UntrustedContentSource)
	}

	// Step 12: Audit log.
	okExtra := s.callExtra(rt, resp.StatusCode, start, false)
	s.logAudit(ctx, audit.ActionGatewayCall, audit.OutcomeOK, okExtra)
	outcome = audit.OutcomeOK

	// Step 13: Write redacted response to client.
	for k, vv := range redactedHeaders {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(redactedBody) //nolint:gosec // G705: body is run through redact.Body which strips secrets; this is an API gateway, not an HTML context
}

// callExtra is the audit detail of a forwarded call.
func (s *Server) callExtra(rt *route.Route, status int, start time.Time, streamed bool) map[string]any {
	extra := map[string]any{
		"provider":    rt.Provider,
		"capability":  rt.Capability,
		"status_code": status,
		"duration_ms": time.Since(start).Milliseconds(),
	}
	if rt.Custom != nil {
		extra["host"] = rt.UpstreamHost
		extra["path"] = rt.UpstreamPath
		extra["method"] = rt.Method
	}
	if streamed {
		extra["streamed"] = true
	}
	return extra
}

// authPlacementSupported reports whether injectAuth can place a credential
// for in. Empty means the default Bearer header.
func authPlacementSupported(in string) bool {
	switch in {
	case "header", "query", "basic", "":
		return true
	}
	return false
}

// injectAuth injects the access token into the upstream request per AuthPlacement.
// Placements the gateway cannot honour are an error, never a silent fallback.
func injectAuth(req *http.Request, placement registry.AuthPlacement, tokenBytes []byte) error {
	if !authPlacementSupported(placement.In) {
		return fmt.Errorf("gateway: unsupported auth placement %q", placement.In)
	}
	if len(tokenBytes) == 0 {
		return nil
	}
	tokenStr := string(tokenBytes)

	switch placement.In {
	case "header":
		if placement.Format != "" {
			req.Header.Set(placement.Name, strings.Replace(placement.Format, "{value}", tokenStr, 1))
		} else if placement.Scheme != "" {
			req.Header.Set(placement.Name, placement.Scheme+" "+tokenStr)
		} else {
			req.Header.Set(placement.Name, tokenStr)
		}
	case "query":
		q := req.URL.Query()
		q.Set(placement.Name, tokenStr)
		req.URL.RawQuery = q.Encode()
	case "basic":
		req.SetBasicAuth(placement.Name, tokenStr)
	default:
		// No placement given: Bearer header.
		req.Header.Set("Authorization", "Bearer "+tokenStr)
	}
	return nil
}

// isErr checks errors with errors.Is semantics.
func isErr(err, target error) bool {
	return errors.Is(err, target)
}

// tokenCaller is the caller kind a token was issued for. A token minted
// before tokens carried the kind is an agent token when it is marked as an LLM
// session and host otherwise, so an old token never becomes a human.
func tokenCaller(t *token.Token) callerkind.Kind {
	switch {
	case t.CallerKind != "":
		return t.CallerKind
	case t.LLMSession:
		return callerkind.Agent
	}
	return callerkind.Host
}

// logAudit writes an audit event; safe when AuditLogger is nil.
func (s *Server) logAudit(ctx context.Context, action audit.Action, outcome audit.Outcome, extra map[string]any) {
	if s.opts.AuditLogger == nil {
		return
	}
	ev := audit.Event{
		Timestamp: time.Now().UTC(),
		Action:    action,
		Outcome:   outcome,
		Extra:     extra,
	}
	if err := s.opts.AuditLogger.Log(ctx, ev); err != nil {
		slog.Error("gateway audit event was not recorded", "action", string(action), "error", err)
	}
}

// auditReadyMiddleware refuses a request with 503 while the audit log cannot
// record events, before the request is read or any upstream is contacted. A
// failure after the upstream answered cannot change that response, so it is
// logged and the next request is refused here.
func (s *Server) auditReadyMiddleware(next http.Handler) http.Handler {
	if s.opts.AuditLogger == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.opts.AuditLogger.Ready(); err != nil {
			slog.Error("gateway refused a request: the audit log is not available", "error", err)
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "the audit log is not available")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// matchRoute is the router lookup for r, false when no router is configured.
func (s *Server) matchRoute(r *http.Request) (*route.Route, bool) {
	if s.router == nil {
		return nil, false
	}
	return s.router.Match(r.Method, r.URL.Path)
}
