package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/placeholder"
)

// maxRetryBody is the largest request body held in memory so a request that
// upstream rejects with 401 can be replayed once with a fresh token. Larger
// bodies (a big push) are streamed and not replayed.
const maxRetryBody = 1 << 20

// githubForward serves one request of a tunnel to a GitHub host. The caller's
// Authorization is replaced by the minted installation token.
func (s *Server) githubForward(w http.ResponseWriter, r *http.Request, host string, inj *GitHubInjector) {
	scheme, refusal := inj.Authorize(host, r.Method, r.URL)
	if refusal != "" {
		s.auditDeny(r.Context(), refusal, host+r.URL.Path)
		jsonError(w, http.StatusForbidden, refusal)
		return
	}
	ctx := r.Context()
	// Every forwarded request needs a log that can record it, not only a mint.
	if s.AuditEmitter != nil {
		if err := audit.Ready(s.AuditEmitter); err != nil {
			s.refuseAudit(w, err)
			return
		}
	}
	tok, err := inj.Token(ctx)
	if errors.Is(err, audit.ErrUnavailable) {
		s.refuseAudit(w, err)
		return
	}
	if err != nil {
		s.auditDeny(ctx, "credential_unavailable", host)
		jsonError(w, http.StatusServiceUnavailable, "credential_unavailable")
		return
	}

	var buffered []byte
	var stream io.Reader
	canReplay := true
	if r.Body != nil && r.Body != http.NoBody {
		head, _ := io.ReadAll(io.LimitReader(r.Body, maxRetryBody+1))
		if len(head) > maxRetryBody {
			stream, canReplay = io.MultiReader(bytes.NewReader(head), r.Body), false
		} else {
			buffered = head
		}
	}

	do := func(token string) (*http.Response, error) {
		var body io.Reader
		switch {
		case stream != nil:
			body = stream
		case buffered != nil:
			body = bytes.NewReader(buffered)
		}
		u := *r.URL
		u.Scheme, u.Host, u.User = "https", host, nil
		req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
		if err != nil {
			return nil, err
		}
		if stream != nil && r.ContentLength > 0 {
			// Keep the caller's framing: a known length stays known upstream.
			req.ContentLength = r.ContentLength
		}
		req.Header = placeholder.ForwardHeaders(r.Header)
		req.Header.Set("Authorization", HeaderValue(scheme, token))
		return s.upstream().RoundTrip(req)
	}

	used := tok
	resp, err := do(tok)
	if err == nil && resp.StatusCode == http.StatusUnauthorized && canReplay {
		// A re-mint is a credential action like the first one.
		if s.AuditEmitter != nil {
			if aerr := audit.Ready(s.AuditEmitter); aerr != nil {
				_ = resp.Body.Close()
				s.refuseAudit(w, aerr)
				return
			}
		}
		if fresh, rerr := inj.Refresh(ctx, tok); rerr == nil {
			_ = resp.Body.Close() // replaced by the retry
			used = fresh
			resp, err = do(fresh)
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled):
		case errors.Is(err, placeholder.ErrForbiddenTarget):
			s.auditDeny(ctx, "destination_refused", host)
			jsonError(w, http.StatusForbidden, "destination_refused")
		default:
			jsonError(w, http.StatusBadGateway, "upstream_error")
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// The minted token is masked wherever GitHub echoes it.
	placeholder.Relay(w, resp, []byte(used), []byte(HeaderValue(scheme, used)))
}
