// Package api — first-run onboarding handlers under /api/onboarding/.
//
// The handlers drive internal/onboarding's flow for the desktop path: they ask
// the machine what is already done, run the step a person chose, and record the
// outcome.
//
// Security invariants:
//   - Provider keys are decoded into sensitiveBytes, are never logged or echoed,
//     and their byte slices are zeroed once the connection is stored. The JSON
//     decoder and the store may hold other copies for a short time (Go strings are
//     immutable), so zeroing narrows the exposure; it does not remove it.
//   - Every error response is {code, message, next} from the onboarding
//     catalogue. The cause of a failure stays in this process.
//   - Reads need a session; every write also needs the CSRF token and is mounted
//     only for sessions with setup scope or more (see server.go).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/onboardsys"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/ui/csrf"
)

// OnboardingSystem is what the onboarding handlers need from the machine.
// *onboardsys.System implements it; tests replace it.
type OnboardingSystem interface {
	ConfiguredVault() string
	VaultStates(ctx context.Context) []onboardsys.VaultState
	ChooseVault(ctx context.Context, id string) error
	BrokerInstalled() bool
	BrokerPlatformError() error
	InstallBroker(ctx context.Context) error
	Agents() []onboardsys.Agent
	AgentInstalled() bool
	InstallAgents(ctx context.Context, ids []string, dryRun bool) ([]onboardsys.AgentResult, error)
	RunCheck(ctx context.Context) (onboardsys.Check, error)
	Try(ctx context.Context, provider string) (onboardsys.TryResult, error)
}

// OnboardingHandlers serves /api/onboarding and below.
type OnboardingHandlers struct {
	// System does the work on the machine.
	System OnboardingSystem
	// Wizard supplies the connection store and the provider catalog.
	Wizard *WizardHandlers
	// GOOS is the operating system the app runs on.
	GOOS string
	// EndpointSecurity shows the macOS Endpoint Security item. It is off until
	// the release includes the extension.
	EndpointSecurity bool
	// Assets is what the release publishes.
	Assets onboarding.Assets
	// Errors receives each failure, for the status API.
	Errors *ErrorLog
	// CanInstall allows the steps that change the machine outside keylatch's own
	// files: the broker install and the agent setup. The server sets it for
	// admin sessions.
	CanInstall bool
	// HTTPClient makes the provider call that verifies a key; nil selects a
	// client with a 10 second timeout.
	HTTPClient *http.Client

	once   sync.Once
	flow   *onboarding.Flow
	ferr   error
	routed map[string]map[string]onboardingRoute
}

// onboardingState is the body of GET /api/onboarding.
type onboardingState struct {
	Path  onboarding.Path        `json:"path"`
	GOOS  string                 `json:"goos"`
	Steps []onboarding.StepState `json:"steps"`
	// Next is the first step that is pending or failed; empty when all are done.
	Next     onboarding.StepID `json:"next,omitempty"`
	Complete bool              `json:"complete"`
	// Extras are the step items to show on this system; each carries its own text.
	Extras []onboarding.Extra `json:"extras"`
	// CopyPath and CopyKeys say where the step text is in onboardingCopy.json:
	// paths[CopyPath][key].
	CopyPath onboarding.Path     `json:"copy_path"`
	CopyKeys []onboarding.StepID `json:"copy_keys"`
}

// maxOnboardingBody bounds a request body; a provider key is far smaller.
const maxOnboardingBody = 64 << 10

// setup builds the flow and the route table once.
func (h *OnboardingHandlers) setup() {
	h.routed = h.buildRoutes()
	h.flow, h.ferr = onboarding.New(onboarding.Env{
		Path:             onboarding.PathDesktop,
		GOOS:             h.GOOS,
		BrokerPlatform:   h.System.BrokerPlatformError(),
		EndpointSecurity: h.EndpointSecurity,
		Assets:           h.Assets,
	}, onboarding.ProbeFunc(h.observe))
}

func (h *OnboardingHandlers) flowOnce() (*onboarding.Flow, error) {
	h.once.Do(h.setup)
	return h.flow, h.ferr
}

// observe derives a step's state from the machine, so a re-run shows the steps
// that are already done as done. Check and try leave no trace on the machine:
// they are done when this run recorded them.
func (h *OnboardingHandlers) observe(id onboarding.StepID) onboarding.Observation {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := false
	switch id {
	case onboarding.StepVault:
		done = h.System.ConfiguredVault() != ""
	case onboarding.StepConnect:
		done = h.Wizard != nil && h.Wizard.isProviderConnected(ctx)
	case onboarding.StepBroker:
		done = h.System.BrokerInstalled()
	case onboarding.StepAgents:
		done = h.System.AgentInstalled()
	}
	if done {
		return onboarding.Observation{Status: onboarding.StatusDone}
	}
	return onboarding.Observation{Status: onboarding.StatusPending}
}

type onboardingRoute func(http.ResponseWriter, *http.Request, *onboarding.Flow)

func (h *OnboardingHandlers) routes() map[string]map[string]onboardingRoute {
	h.once.Do(h.setup)
	return h.routed
}

func (h *OnboardingHandlers) buildRoutes() map[string]map[string]onboardingRoute {
	return map[string]map[string]onboardingRoute{
		"vault":          {http.MethodGet: h.getVault, http.MethodPost: h.postVault},
		"connect/search": {http.MethodGet: h.searchConnect},
		"connect":        {http.MethodPost: h.postConnect},
		"connect/verify": {http.MethodPost: h.postVerify},
		"broker":         {http.MethodGet: h.getBroker, http.MethodPost: h.postBroker},
		"agents":         {http.MethodGet: h.getAgents, http.MethodPost: h.postAgents},
		"check":          {http.MethodPost: h.postCheck},
		"try":            {http.MethodPost: h.postTry},
	}
}

// ServeHTTP routes /api/onboarding and /api/onboarding/{step}[/{action}].
func (h *OnboardingHandlers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.System == nil {
		onboardingFail(w, http.StatusServiceUnavailable, onboarding.ErrRequestInvalid)
		return
	}
	flow, err := h.flowOnce()
	if err != nil {
		onboardingFail(w, http.StatusInternalServerError, onboarding.ErrRequestInvalid)
		return
	}
	route := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/onboarding"), "/")
	if route == "" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			onboardingFail(w, http.StatusMethodNotAllowed, onboarding.ErrRequestInvalid)
			return
		}
		h.state(w, flow)
		return
	}
	methods, ok := h.routes()[route]
	if !ok {
		onboardingFail(w, http.StatusNotFound, onboarding.ErrRequestInvalid)
		return
	}
	fn, ok := methods[r.Method]
	if !ok {
		allow := make([]string, 0, len(methods))
		for m := range methods {
			allow = append(allow, m)
		}
		slices.Sort(allow)
		w.Header().Set("Allow", strings.Join(allow, ", "))
		onboardingFail(w, http.StatusMethodNotAllowed, onboarding.ErrRequestInvalid)
		return
	}
	fn(w, r, flow)
}

func (h *OnboardingHandlers) state(w http.ResponseWriter, flow *onboarding.Flow) {
	st := onboardingState{
		Path: onboarding.PathDesktop, GOOS: h.GOOS, Extras: flow.Extras(),
		CopyPath: onboarding.PathDesktop, CopyKeys: onboarding.Steps(),
		Steps: flow.State(), Complete: flow.Complete(),
	}
	if st.Extras == nil {
		st.Extras = []onboarding.Extra{}
	}
	if next, more := flow.Next(); more {
		st.Next = next.ID
	}
	writeJSON(w, st)
}

// ── error shape ──────────────────────────────────────────────────────────────

// onboardingFail answers with the public form of a catalogue error:
// {code, message, next}. Nothing else about the failure leaves the process.
func onboardingFail(w http.ResponseWriter, status int, err *onboarding.NextStepError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(err.Public())
}

// OnboardingCSRF is the CSRF check for the onboarding routes. A write the check
// refuses is answered in the same {code, message, next} shape as every other
// error of these routes, so the app never has to read plain text.
func OnboardingCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if csrf.Validate(r) != nil {
				onboardingFail(w, http.StatusForbidden, onboarding.ErrRequestInvalid)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// asNextStep returns err's catalogue error, or fallback with err as its cause.
func asNextStep(err error, fallback *onboarding.NextStepError) *onboarding.NextStepError {
	var nse *onboarding.NextStepError
	if errors.As(err, &nse) {
		return nse
	}
	return fallback.With(err)
}

// failStep records the failure of a step and answers with it. An error from
// outside the catalogue becomes fallback.
func (h *OnboardingHandlers) failStep(w http.ResponseWriter, flow *onboarding.Flow, id onboarding.StepID, status int, err error, fallback *onboarding.NextStepError) {
	nse := asNextStep(err, fallback)
	flow.Record(id, onboarding.Observation{Status: onboarding.StatusFailed, Err: nse})
	pub := nse.Public()
	h.Errors.Record(pub.Code, pub.Message)
	onboardingFail(w, status, nse)
}

// done records a step that worked and clears the last error the tray shows.
func (h *OnboardingHandlers) done(flow *onboarding.Flow, id onboarding.StepID) {
	flow.Record(id, onboarding.Observation{Status: onboarding.StatusDone})
	h.Errors.Clear()
}

// invalid answers a request that could not be read, without recording a failed step.
func invalid(w http.ResponseWriter) {
	onboardingFail(w, http.StatusBadRequest, onboarding.ErrRequestInvalid)
}

func decodeOnboarding(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOnboardingBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		invalid(w)
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		invalid(w)
		return false
	}
	return true
}

// ── step 1: vault ────────────────────────────────────────────────────────────

type vaultOption struct {
	onboarding.Choice
	Installed  bool `json:"installed"`
	SignedIn   bool `json:"signed_in"`
	Configured bool `json:"configured"`
}

func (h *OnboardingHandlers) getVault(w http.ResponseWriter, r *http.Request, _ *onboarding.Flow) {
	states := h.System.VaultStates(r.Context())
	out := make([]vaultOption, 0, 3)
	for _, c := range onboarding.VaultChoices() {
		opt := vaultOption{Choice: c}
		for _, s := range states {
			if s.ID == c.ID {
				opt.Installed, opt.SignedIn, opt.Configured = s.Installed, s.SignedIn, s.Configured
			}
		}
		out = append(out, opt)
	}
	writeJSON(w, map[string]any{"choices": out, "configured": h.System.ConfiguredVault()})
}

func (h *OnboardingHandlers) postVault(w http.ResponseWriter, r *http.Request, flow *onboarding.Flow) {
	var req struct {
		Vault string `json:"vault"`
	}
	if !decodeOnboarding(w, r, &req) {
		return
	}
	if !slices.ContainsFunc(onboarding.VaultChoices(), func(c onboarding.Choice) bool { return c.ID == req.Vault }) {
		onboardingFail(w, http.StatusBadRequest, onboarding.ErrVaultUnknown)
		return
	}
	if err := h.System.ChooseVault(r.Context(), req.Vault); err != nil {
		h.failStep(w, flow, onboarding.StepVault, http.StatusConflict, err, onboarding.ErrVaultLocked)
		return
	}
	h.done(flow, onboarding.StepVault)
	writeJSON(w, map[string]any{"ok": true, "vault": req.Vault})
}

// ── step 2: connect ──────────────────────────────────────────────────────────

// connectResult is one catalog entry with the fields to ask for.
type connectResult struct {
	ProviderListItem
	Fields []SecretFieldItem `json:"fields"`
}

func (h *OnboardingHandlers) lister() ProviderLister {
	if h.Wizard != nil && h.Wizard.ProviderSource != nil {
		return h.Wizard.ProviderSource
	}
	return defaultProviderLister{}
}

func (h *OnboardingHandlers) getter() ProviderGetter {
	if h.Wizard != nil && h.Wizard.ProviderDetailSource != nil {
		return h.Wizard.ProviderDetailSource
	}
	return defaultProviderGetter{}
}

func fieldItems(t registry.ConnectionTemplate) []SecretFieldItem {
	fields := make([]SecretFieldItem, 0, len(t.SecretFields))
	for _, sf := range t.SecretFields {
		label := sf.Label
		if label == "" {
			label = sf.Name
		}
		fields = append(fields, SecretFieldItem{Name: sf.Name, Label: label, Required: sf.Required})
	}
	if len(fields) == 0 {
		fields = []SecretFieldItem{{Name: "api_key", Label: "API Key", Required: true}}
	}
	return fields
}

// maxSearchResults bounds the catalog search.
const maxSearchResults = 20

func (h *OnboardingHandlers) searchConnect(w http.ResponseWriter, r *http.Request, _ *onboarding.Flow) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	type scored struct {
		t     registry.ConnectionTemplate
		score int
	}
	var hits []scored
	for _, t := range h.lister().List() {
		if s := fuzzyScore(query, t.Provider, t.DisplayName, t.Category); s >= 0 {
			hits = append(hits, scored{t, s})
		}
	}
	slices.SortStableFunc(hits, func(a, b scored) int {
		if a.score != b.score {
			return a.score - b.score
		}
		return strings.Compare(a.t.Provider, b.t.Provider)
	})
	out := make([]connectResult, 0, maxSearchResults)
	for _, hit := range hits {
		if len(out) == maxSearchResults {
			break
		}
		t := hit.t
		docs := t.DocsURL
		if docs == "" {
			docs = t.Docs.CredentialsURL
		}
		modes := make([]string, 0, len(t.RuntimeSupport.Supported))
		for _, m := range t.RuntimeSupport.Supported {
			modes = append(modes, string(m))
		}
		out = append(out, connectResult{
			ProviderListItem: ProviderListItem{Slug: t.Provider, DisplayName: t.DisplayName, Category: t.Category, DocsURL: docs, RuntimeModes: modes},
			Fields:           fieldItems(t),
		})
	}
	writeJSON(w, map[string]any{"query": query, "results": out})
}

// fuzzyScore returns how well query matches the names, lower being better, or -1
// for no match. An empty query matches everything. A name that starts with the
// query beats one that contains it, which beats one that holds its letters in
// order.
func fuzzyScore(query string, names ...string) int {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return 0
	}
	best := -1
	note := func(s int) {
		if best < 0 || s < best {
			best = s
		}
	}
	for i, name := range names {
		n := strings.ToLower(name)
		switch idx := strings.Index(n, q); {
		case idx == 0:
			note(1 + i)
		case idx > 0:
			note(10 + i)
		case isSubsequence(q, n):
			note(20 + i)
		}
	}
	return best
}

func isSubsequence(q, s string) bool {
	qr := []rune(q)
	i := 0
	for _, c := range s {
		if i < len(qr) && unicode.ToLower(c) == qr[i] {
			i++
		}
	}
	return i == len(qr)
}

func (h *OnboardingHandlers) httpClient() *http.Client {
	if h.HTTPClient != nil {
		return h.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (h *OnboardingHandlers) store() connections.Store {
	if h.Wizard == nil {
		return nil
	}
	return h.Wizard.Store
}

func (h *OnboardingHandlers) postConnect(w http.ResponseWriter, r *http.Request, flow *onboarding.Flow) {
	var req struct {
		Provider string                    `json:"provider"`
		APIKey   sensitiveBytes            `json:"api_key"`
		Fields   map[string]sensitiveBytes `json:"fields"`
	}
	// The key bytes are zeroed on every path out of the handler.
	defer func() {
		req.APIKey.zero()
		for _, f := range req.Fields {
			f.zero()
		}
	}()
	if !decodeOnboarding(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Provider) == "" {
		invalid(w)
		return
	}
	tmpl, err := h.getter().Get(req.Provider)
	if err != nil {
		onboardingFail(w, http.StatusBadRequest, onboarding.ErrProviderUnknown)
		return
	}
	fields := map[string][]byte{}
	for name, v := range req.Fields {
		fields[name] = v
	}
	if len(req.APIKey) > 0 {
		fields["api_key"] = req.APIKey
	}
	for _, sf := range fieldItems(tmpl) {
		if sf.Required && len(strings.TrimSpace(string(fields[sf.Name]))) == 0 {
			onboardingFail(w, http.StatusBadRequest, onboarding.ErrKeyRequired)
			return
		}
	}
	store := h.store()
	if store == nil {
		h.failStep(w, flow, onboarding.StepConnect, http.StatusServiceUnavailable, onboarding.ErrVaultLocked, onboarding.ErrVaultLocked)
		return
	}
	status, err := storeConnection(r.Context(), store, tmpl.Provider, fields)
	if err != nil {
		if errors.Is(err, connections.ErrProviderNotFound) {
			onboardingFail(w, http.StatusBadRequest, onboarding.ErrProviderUnknown)
			return
		}
		h.failStep(w, flow, onboarding.StepConnect, http.StatusInternalServerError, onboarding.ErrConnectVerifyFailed.With(err), onboarding.ErrConnectVerifyFailed)
		return
	}
	if status == connectionAlreadyConnected {
		// The key that is already stored is not checked and the new one is not
		// written: replacing a key is a decision for a person at a terminal.
		onboardingFail(w, http.StatusConflict, onboarding.ErrConnectReplace)
		return
	}
	res, verr := h.verify(r.Context(), store, tmpl.Provider)
	if verr != nil {
		// Only a key the provider says is wrong is removed. When the provider
		// could not be asked, the key is kept and the check can be run again.
		if errors.Is(verr, onboarding.ErrConnectVerifyFailed) {
			if derr := connections.Delete(r.Context(), tmpl.Provider, "default", "default", store); derr != nil {
				verr = onboarding.ErrConnectVerifyFailed.With(fmt.Errorf("%w; removing it failed: %v", verr, derr))
			}
			h.failStep(w, flow, onboarding.StepConnect, http.StatusUnprocessableEntity, verr, onboarding.ErrConnectVerifyFailed)
			return
		}
		h.failStep(w, flow, onboarding.StepConnect, http.StatusServiceUnavailable, verr, onboarding.ErrConnectRetry)
		return
	}
	h.done(flow, onboarding.StepConnect)
	writeJSON(w, map[string]any{"ok": true, "provider": tmpl.Provider, "status": status, "verify": res})
}

// verify makes the provider's test call with the stored key. It returns
// ErrConnectVerifyFailed only when the provider rejected the key; any other
// failure to get an answer (the network, a rate limit, a missing scope) is
// ErrConnectRetry, because it says nothing about the key. The result carries a
// status and a code, never text from the provider.
func (h *OnboardingHandlers) verify(ctx context.Context, store connections.Store, provider string) (connections.TestResult, error) {
	res, err := connections.Test(ctx, provider, "default", "default", store, h.httpClient())
	switch {
	case err != nil:
		return res, onboarding.ErrConnectRetry.With(err)
	case res.Status == connections.TestStatusConnected:
		return res, nil
	case res.Status == connections.TestStatusInvalid:
		return res, onboarding.ErrConnectVerifyFailed.With(fmt.Errorf("the provider answered %q", res.Status))
	}
	return res, onboarding.ErrConnectRetry.With(fmt.Errorf("the provider answered %q", res.Status))
}

func (h *OnboardingHandlers) postVerify(w http.ResponseWriter, r *http.Request, flow *onboarding.Flow) {
	var req struct {
		Provider string `json:"provider"`
	}
	if !decodeOnboarding(w, r, &req) {
		return
	}
	provider, store, ok := h.provider(r.Context(), w, flow, onboarding.StepConnect, req.Provider)
	if !ok {
		return
	}
	res, err := h.verify(r.Context(), store, provider)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, onboarding.ErrConnectVerifyFailed) {
			status = http.StatusUnprocessableEntity
		}
		h.failStep(w, flow, onboarding.StepConnect, status, err, onboarding.ErrConnectRetry)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "provider": provider, "verify": res})
}

// provider checks that a provider is named and known and that a store exists.
// It answers the request itself when not.
func (h *OnboardingHandlers) provider(ctx context.Context, w http.ResponseWriter, flow *onboarding.Flow, step onboarding.StepID, name string) (string, connections.Store, bool) {
	store := h.store()
	if store == nil {
		h.failStep(w, flow, step, http.StatusServiceUnavailable, onboarding.ErrVaultLocked, onboarding.ErrVaultLocked)
		return "", nil, false
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = h.firstConnected(ctx, store)
	}
	if name == "" {
		onboardingFail(w, http.StatusBadRequest, onboarding.ErrProviderUnknown)
		return "", nil, false
	}
	if _, err := h.getter().Get(name); err != nil {
		onboardingFail(w, http.StatusBadRequest, onboarding.ErrProviderUnknown)
		return "", nil, false
	}
	return name, store, true
}

// ── step 3: broker ───────────────────────────────────────────────────────────

func (h *OnboardingHandlers) getBroker(w http.ResponseWriter, _ *http.Request, flow *onboarding.Flow) {
	note := ""
	for _, s := range flow.State() {
		if s.ID == onboarding.StepBroker {
			note = s.Note
		}
	}
	writeJSON(w, map[string]any{
		"installed": h.System.BrokerInstalled(),
		"available": h.System.BrokerPlatformError() == nil,
		"note":      note,
		"adopt":     onboarding.BrokerAdoptHint,
	})
}

func (h *OnboardingHandlers) postBroker(w http.ResponseWriter, r *http.Request, flow *onboarding.Flow) {
	var req struct {
		Install bool `json:"install"`
	}
	if !decodeOnboarding(w, r, &req) {
		return
	}
	if !req.Install {
		flow.Record(onboarding.StepBroker, onboarding.Observation{Status: onboarding.StatusSkipped})
		writeJSON(w, map[string]any{"ok": true, "skipped": true})
		return
	}
	if !h.CanInstall {
		onboardingFail(w, http.StatusForbidden, onboarding.ErrAdminRequired)
		return
	}
	if err := h.System.InstallBroker(r.Context()); err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, onboarding.ErrBrokerUnavailable):
			status = http.StatusConflict
		case errors.Is(err, onboarding.ErrBrokerBusy), errors.Is(err, onboarding.ErrBrokerCooldown):
			// A busy or paused install is not a failed step: the person can try again.
			onboardingFail(w, http.StatusTooManyRequests, asNextStep(err, onboarding.ErrBrokerInstallFailed))
			return
		}
		h.failStep(w, flow, onboarding.StepBroker, status, err, onboarding.ErrBrokerInstallFailed)
		return
	}
	h.done(flow, onboarding.StepBroker)
	writeJSON(w, map[string]any{"ok": true, "installed": true, "adopt": onboarding.BrokerAdoptHint})
}

// ── step 4: agents ───────────────────────────────────────────────────────────

func (h *OnboardingHandlers) getAgents(w http.ResponseWriter, _ *http.Request, _ *onboarding.Flow) {
	agents := h.System.Agents()
	if agents == nil {
		agents = []onboardsys.Agent{}
	}
	writeJSON(w, map[string]any{"agents": agents})
}

func (h *OnboardingHandlers) postAgents(w http.ResponseWriter, r *http.Request, flow *onboarding.Flow) {
	var req struct {
		Agents []string `json:"agents"`
		// DryRun returns the changes as diffs and writes nothing.
		DryRun bool `json:"dry_run"`
	}
	if !decodeOnboarding(w, r, &req) {
		return
	}
	if len(req.Agents) == 0 {
		if req.DryRun {
			onboardingFail(w, http.StatusBadRequest, onboarding.ErrNoAgents)
			return
		}
		flow.Record(onboarding.StepAgents, onboarding.Observation{Status: onboarding.StatusSkipped})
		writeJSON(w, map[string]any{"ok": true, "skipped": true})
		return
	}
	if !req.DryRun && !h.CanInstall {
		onboardingFail(w, http.StatusForbidden, onboarding.ErrAdminRequired)
		return
	}
	results, err := h.System.InstallAgents(r.Context(), req.Agents, req.DryRun)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, onboarding.ErrNoAgents) {
			status = http.StatusBadRequest
		}
		if req.DryRun {
			onboardingFail(w, status, asNextStep(err, onboarding.ErrAgentSetupFailed))
			return
		}
		h.failStep(w, flow, onboarding.StepAgents, status, err, onboarding.ErrAgentSetupFailed)
		return
	}
	if !req.DryRun {
		h.done(flow, onboarding.StepAgents)
	}
	writeJSON(w, map[string]any{"ok": true, "dry_run": req.DryRun, "results": results})
}

// ── step 5: check ────────────────────────────────────────────────────────────

func (h *OnboardingHandlers) postCheck(w http.ResponseWriter, r *http.Request, flow *onboarding.Flow) {
	res, err := h.System.RunCheck(r.Context())
	if err != nil {
		h.failStep(w, flow, onboarding.StepCheck, http.StatusInternalServerError, err, onboarding.ErrCheckFailed)
		return
	}
	if res.Healthy {
		h.done(flow, onboarding.StepCheck)
	} else {
		flow.Record(onboarding.StepCheck, onboarding.Observation{Status: onboarding.StatusFailed, Err: onboarding.ErrCheckFailed})
	}
	writeJSON(w, map[string]any{"ok": res.Healthy, "check": res})
}

// ── step 6: try ──────────────────────────────────────────────────────────────

func (h *OnboardingHandlers) postTry(w http.ResponseWriter, r *http.Request, flow *onboarding.Flow) {
	var req struct {
		Provider string `json:"provider"`
	}
	if !decodeOnboarding(w, r, &req) {
		return
	}
	provider, _, ok := h.provider(r.Context(), w, flow, onboarding.StepTry, req.Provider)
	if !ok {
		return
	}
	res, err := h.System.Try(r.Context(), provider)
	if err != nil {
		if errors.Is(err, onboarding.ErrTryBusy) {
			onboardingFail(w, http.StatusTooManyRequests, onboarding.ErrTryBusy)
			return
		}
		status := http.StatusBadGateway
		if errors.Is(err, onboarding.ErrTryPolicy) || errors.Is(err, onboarding.ErrTryNotRunnable) {
			status = http.StatusConflict
		}
		h.failStep(w, flow, onboarding.StepTry, status, err, onboarding.ErrTryFailed)
		return
	}
	h.done(flow, onboarding.StepTry)
	writeJSON(w, map[string]any{"ok": true, "provider": provider, "response": redactedResponse(res)})
}

// redactedResponse is the test request's answer as the person reads it: whether
// it worked, the status code and how long it took. The provider's answer is not
// read at all, so it cannot carry a secret.
func redactedResponse(res onboardsys.TryResult) string {
	var b strings.Builder
	b.WriteString("status: ok\n")
	if res.HTTP != 0 {
		fmt.Fprintf(&b, "http: %d\n", res.HTTP)
	}
	fmt.Fprintf(&b, "took: %s\n", res.Took)
	b.WriteString("body: hidden")
	return b.String()
}

// firstConnected returns the first provider with a stored connection, or "".
func (h *OnboardingHandlers) firstConnected(ctx context.Context, store connections.Store) string {
	entries, err := store.List(ctx, "default/")
	if err != nil {
		return ""
	}
	var found []string
	for _, e := range entries {
		// default/<category>/<provider>/meta
		if parts := strings.Split(e.Path, "/"); len(parts) == 4 && parts[3] == "meta" {
			found = append(found, parts[2])
		}
	}
	if len(found) == 0 {
		return ""
	}
	slices.Sort(found)
	return found[0]
}
