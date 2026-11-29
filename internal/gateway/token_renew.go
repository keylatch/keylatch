package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/gateway/token"
)

// RenewPath lets the holder of a renewable gateway token exchange it for its
// successor. The request carries the token in Authorization and nothing that
// could change what the successor grants.
const RenewPath = "/token/renew"

const maxRenewBodyBytes = 1 << 10

// RenewRequest is the optional body of POST /token/renew.
type RenewRequest struct {
	// OverlapSeconds is how long the presented token keeps working after the
	// successor is issued: omitted means the default (5 minutes), 0 revokes it
	// at once, and anything above 15 minutes is cut to 15 minutes.
	OverlapSeconds *int `json:"overlap_seconds,omitempty"`
}

// RenewReply is the answer of POST /token/renew.
type RenewReply struct {
	Token      string `json:"token"`
	ID         string `json:"id"`
	Accessor   string `json:"accessor"`
	ExpiresAt  string `json:"expires_at"`
	RenewUntil string `json:"renew_until"`
}

// renewHandler issues the successor of the presented token. No capability is
// needed: the caller proves possession of the token it replaces, and the
// successor carries exactly the same claims.
func (s *Server) renewHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	jwtStr, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || jwtStr == "" {
		writeError(w, http.StatusUnauthorized, "missing_token", "authorization token required")
		return
	}
	overlap := token.DefaultRenewOverlap
	var req RenewRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRenewBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "the body is too large")
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", `body must be empty or {"overlap_seconds":N}`)
			return
		}
		if req.OverlapSeconds != nil {
			if *req.OverlapSeconds < 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "overlap_seconds must not be negative")
				return
			}
			overlap = time.Duration(*req.OverlapSeconds) * time.Second
		}
	}

	signed, next, err := token.Renew(jwtStr, s.opts.SigningKey, s.opts.TokenStorePath, overlap)
	if err != nil {
		status, code, msg := http.StatusUnauthorized, "token_invalid", "token verification failed"
		switch {
		case errors.Is(err, token.ErrNotRenewable):
			status, code, msg = http.StatusForbidden, "not_renewable", "the token was not created renewable, or has a use limit or binding"
		case errors.Is(err, token.ErrRenewWindowClosed):
			status, code, msg = http.StatusForbidden, "renew_window_closed", "the token's renewal window has closed; create a new token"
		case errors.Is(err, token.ErrAlreadyRenewed):
			status, code, msg = http.StatusConflict, "already_renewed", "a successor was already issued for this token"
		}
		writeError(w, status, code, msg)
		s.logAudit(ctx, audit.ActionTokenIssue, audit.OutcomeDenied, map[string]any{"via": "renew", "error": code})
		return
	}
	s.logAudit(ctx, audit.ActionTokenIssue, audit.OutcomeOK, map[string]any{
		"via": "renew", "actor": next.Actor, "accessor": next.Accessor, "renewed_from": next.RenewedFrom,
		"expires_at": next.ExpiresAt.Format(time.RFC3339),
	})
	reply := RenewReply{Token: signed, ID: next.ID, Accessor: next.Accessor, ExpiresAt: next.ExpiresAt.Format(time.RFC3339)}
	if next.RenewUntil != nil {
		reply.RenewUntil = next.RenewUntil.Format(time.RFC3339)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(reply)
}
