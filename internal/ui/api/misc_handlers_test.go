package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/ui/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mxGetJSON(t *testing.T, h http.Handler, method, path string) (int, map[string]interface{}) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	var body map[string]interface{}
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&body))
	}
	return rec.Code, body
}

func TestStatusHandler_DemoBanner(t *testing.T) {
	t.Parallel()
	code, body := mxGetJSON(t, &api.StatusHandler{Scope: "admin", Demo: true}, http.MethodGet, "/api/status")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, body["ok"])
	assert.Equal(t, "admin", body["scope"])
	assert.Equal(t, true, body["demo"])
	assert.Contains(t, body["demo_banner"], "Demo mode")

	code, body = mxGetJSON(t, &api.StatusHandler{Scope: "read"}, http.MethodGet, "/api/status")
	require.Equal(t, http.StatusOK, code)
	_, hasBanner := body["demo_banner"]
	assert.False(t, hasBanner)

	code, _ = mxGetJSON(t, &api.StatusHandler{}, http.MethodPost, "/api/status")
	assert.Equal(t, http.StatusMethodNotAllowed, code)
}

func TestPMBrowse_AWSAndVaultParsing(t *testing.T) {
	t.Parallel()
	aws := `{"SecretList":[{"ARN":"arn:aws:secretsmanager:eu-west-1:1:secret:a","Name":"a"}]}`
	cases := []struct {
		pm, out   string
		wantItems []api.PMBrowseItem
	}{
		{"aws_sm", aws, []api.PMBrowseItem{{ID: "arn:aws:secretsmanager:eu-west-1:1:secret:a", Title: "a"}}},
		{"aws_sm", "garbage", []api.PMBrowseItem{}},
		{"hashivault", `["one","two/"]`, []api.PMBrowseItem{{ID: "one", Title: "one"}, {ID: "two/", Title: "two/"}}},
		{"hashivault", "{", []api.PMBrowseItem{}},
		{"op", "not-json", []api.PMBrowseItem{}},
	}
	for _, tc := range cases {
		h := api.NewPMBrowseHandler(newBrowseRunner([]byte(tc.out), 0))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/pm-browse?pm="+tc.pm, nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var resp api.PMBrowseResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.True(t, resp.Authenticated, tc.pm)
		if len(tc.wantItems) == 0 {
			assert.Empty(t, resp.Items, tc.pm+" "+tc.out)
		} else {
			assert.Equal(t, tc.wantItems, resp.Items)
		}
	}
}

func TestPMBrowse_RunnerErrorMeansUnauthenticated(t *testing.T) {
	t.Parallel()
	failing := func(context.Context, string, []string) ([]byte, int, error) {
		return nil, 1, errors.New("boom")
	}
	hints := map[string]string{"op": "op signin", "aws_sm": "aws configure", "hashivault": "vault login"}
	for pm, hint := range hints {
		rec := httptest.NewRecorder()
		api.NewPMBrowseHandler(failing).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/pm-browse?pm="+pm, nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var resp api.PMBrowseResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.False(t, resp.Authenticated, pm)
		assert.Contains(t, resp.Hint, hint)
	}
}

func mxFakeBinDir(t *testing.T, scripts map[string]string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fakes need a POSIX shell")
	}
	dir := t.TempDir()
	for name, body := range scripts {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755)) //nolint:gosec // test fake must be executable
	}
	return dir
}

func TestPMBrowse_DefaultRunnerExecutesCLI(t *testing.T) {
	dir := mxFakeBinDir(t, map[string]string{
		"op":    `echo '[{"id":"i1","title":"Item One"}]'` + "\n",
		"vault": "echo denied >&2\nexit 2\n",
	})
	t.Setenv("PATH", dir)
	h := api.NewPMBrowseHandler(nil)

	decode := func(pm string) api.PMBrowseResponse {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/pm-browse?pm="+pm, nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var resp api.PMBrowseResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		return resp
	}

	op := decode("op")
	assert.True(t, op.Authenticated)
	assert.Equal(t, []api.PMBrowseItem{{ID: "i1", Title: "Item One"}}, op.Items)

	vault := decode("hashivault")
	assert.False(t, vault.Authenticated, "non-zero exit means not signed in")

	aws := decode("aws_sm")
	assert.False(t, aws.Authenticated, "missing binary means not signed in")
	assert.Contains(t, aws.Hint, "aws configure")
}

func TestPMDetect_DefaultDetectionUsesPATH(t *testing.T) {
	dir := mxFakeBinDir(t, map[string]string{"aws": "exit 0\n", "vault": "exit 0\n"})
	t.Setenv("PATH", dir)
	api.ResetPMCache()
	t.Cleanup(api.ResetPMCache)

	code, body := mxGetJSON(t, &api.PMDetectHandler{}, http.MethodGet, "/api/password-managers")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, map[string]interface{}{"op": false, "aws_sm": true, "hashivault": true}, body)

	// The result is cached for the process lifetime until reset.
	t.Setenv("PATH", t.TempDir())
	_, body = mxGetJSON(t, &api.PMDetectHandler{}, http.MethodGet, "/api/password-managers")
	assert.Equal(t, true, body["aws_sm"])

	api.ResetPMCache()
	_, body = mxGetJSON(t, &api.PMDetectHandler{}, http.MethodGet, "/api/password-managers")
	assert.Equal(t, false, body["aws_sm"])
}

func TestFieldValidationError_Message(t *testing.T) {
	t.Parallel()
	ve := api.ValidateRefURI("api_key", "  ")
	require.NotNil(t, ve)
	assert.Equal(t, `field "api_key": reference URI must not be empty`, ve.Error())
}
