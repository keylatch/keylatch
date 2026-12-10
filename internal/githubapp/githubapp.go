// Package githubapp creates a GitHub App for the person through GitHub's
// manifest flow and finds where it was installed. The App's private key goes
// from GitHub's reply to the caller's hands in memory only: nothing here
// writes it, logs it or puts it in an error.
package githubapp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"github.com/keylatch/keylatch/internal/broker/strategies"
)

// DefaultWebBase is where the person's browser creates the App.
const DefaultWebBase = "https://github.com"

// FlowLimit is how long the whole flow may take.
const FlowLimit = 10 * time.Minute

// maxConns is how many connections the loopback page serves at once.
const maxConns = 8

const homepage = "https://keylatch.dev"

// The ways the flow ends without an App. None carries GitHub's text.
var (
	ErrTimeout        = errors.New("github did not answer in time")
	ErrNotInstalled   = errors.New("the app was created but not installed in time")
	ErrNoRepositories = errors.New("no repository was chosen")
	ErrUnreachable    = errors.New("github could not be reached")
	ErrExchange       = errors.New("github did not hand over the app")
	ErrBadKey         = errors.New("the app's key is not usable")
	ErrListen         = errors.New("no local address is available")
	ErrAppMismatch    = errors.New("the app is not what was asked for")
)

// AppError wraps a failure that came after the App was created, so the App is
// still on GitHub. SettingsURL is where the person can delete it.
type AppError struct {
	Slug        string
	SettingsURL string
	Err         error
}

func (e *AppError) Error() string { return e.Err.Error() }
func (e *AppError) Unwrap() error { return e.Err }

var (
	orgRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	slugRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
	loginRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}$`)
)

// ValidOrg reports whether name can be an organization on GitHub.
func ValidOrg(name string) bool { return orgRE.MatchString(name) }

// Config sets one run. The zero value talks to github.com for a personal
// account with a ten minute limit.
type Config struct {
	// WebBase and APIBase default to github.com and api.github.com.
	WebBase string
	APIBase string
	HTTP    *http.Client
	// Org makes an organization the owner of the App instead of the person.
	Org string
	// Timeout is the limit for the whole flow; PollEvery is the wait between
	// looks for the installation.
	Timeout   time.Duration
	PollEvery time.Duration
	// Open sends the person's browser to the address. ShowURL is called with
	// the address when Open is missing or fails.
	Open func(startURL string) error
	// ShowURL is called with the address when Open is missing or fails, and
	// again once HintAfter has passed with no answer from GitHub, so a closed
	// tab can be reopened.
	ShowURL   func(startURL string)
	HintAfter time.Duration
}

// Installation is one account the App is installed on, with the repositories
// it can reach.
type Installation struct {
	ID    int64
	Owner string
	Repos []string
}

// Result is the new App. It holds the private key: pass Key on, then Zero it.
type Result struct {
	AppID string
	Slug  string
	// Name, Owner and Permissions are what GitHub says about the new App.
	Name string
	// AskedName is the name the manifest asked for; GitHub may change it.
	AskedName   string
	Owner       string
	OwnerType   string
	Permissions map[string]string
	// SettingsURL is where the App can be deleted.
	SettingsURL   string
	Key           []byte
	Installations []Installation
	// Skipped are accounts that were left out, with a sentence that is safe to
	// show.
	Skipped []Problem
}

// Zero overwrites the key.
func (r *Result) Zero() { clear(r.Key) }

func (c Config) web() string {
	if c.WebBase == "" {
		return DefaultWebBase
	}
	return strings.TrimRight(c.WebBase, "/")
}

func (c Config) api() API { return API{Base: c.APIBase, HTTP: c.HTTP} }

// settingsURL is the page of the App's settings, in the organization's pages
// when an organization owns it.
func (c Config) settingsURL(a *app) string {
	if a.ownerType == "Organization" && ValidOrg(a.owner) {
		return c.web() + "/organizations/" + a.owner + "/settings/apps/" + a.slug
	}
	return c.web() + "/settings/apps/" + a.slug
}

func (c Config) manifestPage() string {
	if c.Org != "" {
		return c.web() + "/organizations/" + c.Org + "/settings/apps/new"
	}
	return c.web() + "/settings/apps/new"
}

type manifest struct {
	Name        string            `json:"name"`
	URL         string            `json:"url"`
	RedirectURL string            `json:"redirect_url"`
	Public      bool              `json:"public"`
	Permissions map[string]string `json:"default_permissions"`
}

// Create runs the flow: it serves a one-time page on the loopback address,
// sends the person to GitHub to create the App, takes the code GitHub returns,
// exchanges it for the key, then waits for the person to install the App and
// lists what it can reach.
func Create(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.Org != "" && !ValidOrg(cfg.Org) {
		return nil, ErrExchange
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = FlowLimit
	}
	pollEvery := cfg.PollEvery
	if pollEvery <= 0 {
		pollEvery = 2 * time.Second
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timedOut := func(err error) error {
		if parent.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return err
		}
		return ctx.Err()
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, ErrListen
	}
	state, err1 := randomToken()
	startKey, err2 := randomToken()
	suffix := make([]byte, 3)
	_, err3 := rand.Read(suffix)
	if err := errors.Join(err1, err2, err3); err != nil {
		_ = ln.Close()
		return nil, ErrListen
	}
	addr := ln.Addr().String()
	askedName := "Keylatch " + hex.EncodeToString(suffix)
	m, err := json.Marshal(manifest{
		Name:        askedName,
		URL:         homepage,
		RedirectURL: "http://" + addr + "/callback",
		Permissions: Permissions,
	})
	if err != nil {
		_ = ln.Close()
		return nil, ErrListen
	}

	type created struct {
		app *app
		err error
	}
	got := make(chan created, 1)
	var arrived atomic.Bool
	srv := &server{
		addr:       addr,
		state:      state,
		startKey:   startKey,
		formAction: cfg.manifestPage() + "?state=" + url.QueryEscape(state),
		manifest:   string(m),
		onCode: func(_ context.Context, code string) (string, error) {
			arrived.Store(true)
			// A closed tab must not cancel the exchange: the code is used
			// once, and an App without its key is of no use to anyone.
			cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer ccancel()
			a, err := cfg.api().convert(cctx, code, cfg.Org)
			if err != nil {
				if a != nil {
					err = &AppError{Slug: a.slug, SettingsURL: cfg.settingsURL(a), Err: err}
				}
				got <- created{err: err}
				return "", err
			}
			got <- created{app: a}
			return cfg.web() + "/apps/" + a.slug + "/installations/new", nil
		},
	}
	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      time.Minute,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() { _ = hs.Serve(netutil.LimitListener(ln, maxConns)) }()
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer scancel()
		_ = hs.Shutdown(sctx)
	}()

	start := srv.startURL()
	if cfg.Open == nil || cfg.Open(start) != nil {
		if cfg.ShowURL != nil {
			cfg.ShowURL(start)
		}
	}

	if cfg.ShowURL != nil {
		hint := cfg.HintAfter
		if hint <= 0 {
			hint = 45 * time.Second
		}
		t := time.AfterFunc(hint, func() {
			if !arrived.Load() {
				cfg.ShowURL(start)
			}
		})
		defer t.Stop()
	}

	var a *app
	select {
	case c := <-got:
		if c.err != nil {
			return nil, c.err
		}
		a = c.app
	case <-ctx.Done():
		return nil, timedOut(ErrTimeout)
	}
	defer clear(a.key)
	// From here the App exists on GitHub.
	settings := cfg.settingsURL(a)
	fail := func(err error) (*Result, error) {
		return nil, &AppError{Slug: a.slug, SettingsURL: settings, Err: err}
	}

	key, err := strategies.ParseGitHubAppPrivateKey(a.key)
	if err != nil {
		return fail(ErrBadKey)
	}
	appID := strconv.FormatInt(a.id, 10)
	signer := strategies.NewGitHubAppInstallationStrategy(appID, "0", key, strategies.WithGitHubAPIBase(cfg.api().base()), strategies.WithGitHubHTTPClient(cfg.api().client()))

	var found []installation
	for {
		found, err = cfg.api().installations(ctx, signer)
		if err != nil && ctx.Err() == nil && !errors.Is(err, ErrUnreachable) {
			return nil, err
		}
		if err == nil && len(found) > 0 {
			break
		}
		select {
		case <-ctx.Done():
			return fail(timedOut(ErrNotInstalled))
		case <-time.After(pollEvery):
		}
	}

	res := &Result{AppID: appID, Slug: a.slug, Name: a.name, AskedName: askedName, Owner: a.owner, OwnerType: a.ownerType, Permissions: a.perms, SettingsURL: settings, Key: append([]byte(nil), a.key...)}
	for _, in := range found {
		owner := strings.ToLower(in.Account.Login)
		if !loginRE.MatchString(owner) {
			res.Skipped = append(res.Skipped, Problem{Repo: in.Account.Login, Reason: "This account name cannot be used."})
			continue
		}
		s := strategies.NewGitHubAppInstallationStrategy(appID, strconv.FormatInt(in.ID, 10), key, strategies.WithGitHubAPIBase(cfg.api().base()), strategies.WithGitHubHTTPClient(cfg.api().client()))
		repos, err := ListRepos(ctx, s, cfg.api())
		if err != nil {
			res.Zero()
			if ctx.Err() != nil {
				return fail(timedOut(ErrNotInstalled))
			}
			return fail(err)
		}
		if len(repos) == 0 {
			continue
		}
		res.Installations = append(res.Installations, Installation{ID: in.ID, Owner: owner, Repos: repos})
	}
	if len(res.Installations) == 0 {
		res.Zero()
		return fail(ErrNoRepositories)
	}
	return res, nil
}
