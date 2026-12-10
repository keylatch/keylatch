package githubapp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/broker/strategies"
)

// maxReply bounds any GitHub reply. A listing of installation repositories
// describes each repository in several kilobytes, a hundred to a page, so
// anything near 64 KB would cut a normal reply short.
const maxReply = 32 << 20

const maxRepoPages = 50

const maxInstallPages = 10

// MaxInspected is how many repositories of one installation are tried; the
// rest are counted, not tested.
const MaxInspected = 100

// repoRE is what GitHub allows in "owner/name"; a name outside it is never
// shown or used.
var repoRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)

// inspectWorkers is how many repositories are checked at the same time.
const inspectWorkers = 8

// Permissions is the most the App asks for and the most a token is asked for.
var Permissions = map[string]string{
	"contents":      "write",
	"pull_requests": "write",
	"metadata":      "read",
}

// API reaches GitHub's REST API.
type API struct {
	Base string
	HTTP *http.Client
}

func (a API) client() *http.Client {
	if a.HTTP != nil {
		return a.HTTP
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (a API) base() string {
	if a.Base == "" {
		return strategies.DefaultGitHubAPIBase
	}
	return strings.TrimRight(a.Base, "/")
}

// do sends one request and returns the status and the whole reply. No error
// carries a URL, a header or a body: they may hold a code or a token.
func (a API) do(ctx context.Context, method, path, bearer string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.base()+path, nil)
	if err != nil {
		return 0, nil, ErrUnreachable
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := a.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, ErrUnreachable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return 0, nil, ErrUnreachable
	}
	return resp.StatusCode, body, nil
}

type installation struct {
	ID          int64   `json:"id"`
	SuspendedAt *string `json:"suspended_at"`
	Account     struct {
		Login string `json:"login"`
	} `json:"account"`
}

// installations lists the App's active installations; the strategy signs the
// App's own token.
func (a API) installations(ctx context.Context, s *strategies.GitHubAppInstallationStrategy) ([]installation, error) {
	jwt, err := s.SignedAppJWT()
	if err != nil {
		return nil, ErrBadKey
	}
	var active []installation
	for page := 1; page <= maxInstallPages; page++ {
		status, body, err := a.do(ctx, http.MethodGet, "/app/installations?per_page=100&page="+strconv.Itoa(page), jwt)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, ErrUnreachable
		}
		var batch []installation
		if err := json.Unmarshal(body, &batch); err != nil {
			return nil, ErrUnreachable
		}
		for _, in := range batch {
			if in.SuspendedAt == nil && in.ID > 0 && in.Account.Login != "" {
				active = append(active, in)
			}
		}
		if len(batch) < 100 {
			break
		}
	}
	return active, nil
}

// ListRepos returns every repository the installation of s can reach, as
// "owner/name".
func ListRepos(ctx context.Context, s *strategies.GitHubAppInstallationStrategy, a API) ([]string, error) {
	res, err := s.Exchange(ctx, "", "", "")
	if err != nil {
		return nil, ErrUnreachable
	}
	token := res.TokenBytes()
	res.Zero()
	defer clear(token)
	defer revokeQuietly(s, token)

	var repos []string
	for page := 1; page <= maxRepoPages; page++ {
		status, body, err := a.do(ctx, http.MethodGet, "/installation/repositories?per_page=100&page="+strconv.Itoa(page), string(token))
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, ErrUnreachable
		}
		var reply struct {
			TotalCount   int `json:"total_count"`
			Repositories []struct {
				FullName string `json:"full_name"`
			} `json:"repositories"`
		}
		if err := json.Unmarshal(body, &reply); err != nil {
			return nil, ErrUnreachable
		}
		for _, r := range reply.Repositories {
			if repoRE.MatchString(r.FullName) {
				repos = append(repos, r.FullName)
			}
		}
		if len(reply.Repositories) == 0 || len(repos) >= reply.TotalCount {
			break
		}
	}
	return repos, nil
}

func revokeQuietly(s *strategies.GitHubAppInstallationStrategy, token []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = s.Revoke(ctx, token)
}

// Problem is a repository or account that cannot be used, with a sentence that
// is safe to show.
type Problem struct {
	Repo   string
	Reason string
}

// Report is what Inspect found.
type Report struct {
	Good []string
	Bad  []Problem
	// Untested is how many repositories were left out beyond MaxInspected.
	Untested int
}

// Inspect lists the repositories of the installation behind s and checks each
// one by getting a token limited to it with the permissions the App asks for,
// then revoking that token. A repository that fails is reported and the rest
// are still checked.
func Inspect(ctx context.Context, s *strategies.GitHubAppInstallationStrategy, a API) (Report, error) {
	repos, err := ListRepos(ctx, s, a)
	if err != nil {
		return Report{}, err
	}
	var untested int
	if len(repos) > MaxInspected {
		untested = len(repos) - MaxInspected
		repos = repos[:MaxInspected]
	}
	reasons := make([]string, len(repos))
	var wg sync.WaitGroup
	sem := make(chan struct{}, inspectWorkers)
	for i, repo := range repos {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			reasons[i] = checkRepo(ctx, s, repo)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	rep := Report{Untested: untested}
	for i, repo := range repos {
		if reasons[i] == "" {
			rep.Good = append(rep.Good, repo)
		} else {
			rep.Bad = append(rep.Bad, Problem{Repo: repo, Reason: reasons[i]})
		}
	}
	return rep, nil
}

func checkRepo(ctx context.Context, s *strategies.GitHubAppInstallationStrategy, repo string) string {
	tok, err := s.MintScoped(ctx, strategies.GitHubAppScope{Repository: repo, Permissions: Permissions}, time.Hour)
	if err != nil {
		if errors.Is(err, strategies.ErrScopeMismatch) {
			return "GitHub gave different access than asked."
		}
		return "GitHub did not give access."
	}
	revokeQuietly(s, tok.Token)
	tok.Zero()
	return ""
}

// AppOwner returns who owns the App the strategy signs for: the account's
// login and whether it is a "User" or an "Organization". Both are empty when
// GitHub does not say.
func (a API) AppOwner(ctx context.Context, s *strategies.GitHubAppInstallationStrategy) (login, kind string) {
	jwt, err := s.SignedAppJWT()
	if err != nil {
		return "", ""
	}
	status, body, err := a.do(ctx, http.MethodGet, "/app", jwt)
	if err != nil || status != http.StatusOK {
		return "", ""
	}
	var reply struct {
		Owner struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"owner"`
	}
	if json.Unmarshal(body, &reply) != nil || !orgRE.MatchString(reply.Owner.Login) {
		return "", ""
	}
	return reply.Owner.Login, reply.Owner.Type
}

// InstallationsPage is where the person chooses which repositories an App may
// use: under the organization's pages when an organization owns it.
func InstallationsPage(webBase, owner, kind string) string {
	if webBase == "" {
		webBase = DefaultWebBase
	}
	webBase = strings.TrimRight(webBase, "/")
	if kind == "Organization" && orgRE.MatchString(owner) {
		return webBase + "/organizations/" + owner + "/settings/installations"
	}
	return webBase + "/settings/installations"
}
