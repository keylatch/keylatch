package awssm_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/awssm"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// smFake is a stateful Secrets Manager JSON-protocol server with the
// behaviour the backend must cope with: Delete schedules deletion by default,
// a scheduled secret answers InvalidRequestException on read and stays
// visible to DescribeSecret, RestoreSecret brings it back, ListSecrets hides
// it and honours the name prefix filter.
type smFake struct {
	mu      sync.Mutex
	secrets map[string]*smSecret
}

type smSecret struct {
	str     *string
	bin     []byte
	deleted *time.Time
}

func newSMFake(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(&smFake{secrets: map[string]*smSecret{}})
	t.Cleanup(srv.Close)
	bkAWSEnv(t, srv.URL)
	return srv
}

func smErr(w http.ResponseWriter, typ string) {
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, `{"__type":"`+typ+`","message":"fake"}`)
}

func (f *smFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	target := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "secretsmanager.")
	id, _ := body["SecretId"].(string)
	if id == "" {
		id, _ = body["Name"].(string)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	s := f.secrets[id]
	put := func(s *smSecret) {
		s.str, s.bin = nil, nil
		if v, ok := body["SecretString"].(string); ok {
			s.str = &v
		}
		if v, ok := body["SecretBinary"].(string); ok {
			s.bin, _ = base64.StdEncoding.DecodeString(v)
		}
	}
	switch target {
	case "CreateSecret":
		if s != nil {
			smErr(w, "ResourceExistsException")
			return
		}
		s = &smSecret{}
		put(s)
		f.secrets[id] = s
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": id, "ARN": "arn:fake:" + id})
	case "DescribeSecret":
		if s == nil {
			smErr(w, "ResourceNotFoundException")
			return
		}
		out := map[string]any{"Name": id, "ARN": "arn:fake:" + id}
		if s.deleted != nil {
			out["DeletedDate"] = float64(s.deleted.Unix())
		}
		_ = json.NewEncoder(w).Encode(out)
	case "PutSecretValue":
		if s == nil {
			smErr(w, "ResourceNotFoundException")
			return
		}
		if s.deleted != nil {
			smErr(w, "InvalidRequestException")
			return
		}
		put(s)
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": id})
	case "GetSecretValue":
		if s == nil {
			smErr(w, "ResourceNotFoundException")
			return
		}
		if s.deleted != nil {
			smErr(w, "InvalidRequestException")
			return
		}
		out := map[string]any{"Name": id, "ARN": "arn:fake:" + id}
		if s.str != nil {
			out["SecretString"] = *s.str
		}
		if s.bin != nil {
			out["SecretBinary"] = s.bin
		}
		_ = json.NewEncoder(w).Encode(out)
	case "DeleteSecret":
		if s == nil {
			smErr(w, "ResourceNotFoundException")
			return
		}
		if force, _ := body["ForceDeleteWithoutRecovery"].(bool); force {
			delete(f.secrets, id)
		} else {
			now := time.Now()
			s.deleted = &now
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": id})
	case "RestoreSecret":
		if s == nil {
			smErr(w, "ResourceNotFoundException")
			return
		}
		s.deleted = nil
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": id})
	case "ListSecrets":
		var prefix string
		if fl, ok := body["Filters"].([]any); ok && len(fl) > 0 {
			if m, ok := fl[0].(map[string]any); ok && m["Key"] == "name" {
				if vs, ok := m["Values"].([]any); ok && len(vs) > 0 {
					prefix, _ = vs[0].(string)
				}
			}
		}
		names := make([]string, 0, len(f.secrets))
		for n, sec := range f.secrets {
			if sec.deleted == nil && strings.HasPrefix(n, prefix) {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		list := make([]map[string]any, 0, len(names))
		for _, n := range names {
			list = append(list, map[string]any{"Name": n, "ARN": "arn:fake:" + n})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"SecretList": list})
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"UnknownOperationException"}`)
	}
}

func TestCompliance(t *testing.T) {
	srv := newSMFake(t)
	ak, sk := bkAWSCreds()
	open := func() backend.Backend {
		b, err := awssm.Open(context.Background(), awssm.Options{Region: "us-east-1", AccessKey: ak, SecretKey: sk, Endpoint: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	backendtest.RunBackendComplianceTests(t, open)

	t.Setenv("KEYLATCH_E2E_SMFAKE_ENDPOINT", srv.URL)
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:   "smfake",
		Env:  []string{"KEYLATCH_E2E_SMFAKE_ENDPOINT"},
		Open: func(*testing.T) backend.Backend { return open() },
	})
}

func TestBinaryValueRoundTrips(t *testing.T) {
	srv := newSMFake(t)
	ak, sk := bkAWSCreds()
	b, err := awssm.Open(context.Background(), awssm.Options{Region: "us-east-1", AccessKey: ak, SecretKey: sk, Endpoint: srv.URL})
	require.NoError(t, err)
	want := []byte{0xff, 0x00, 0xfe, 'k'}
	require.NoError(t, b.Set(context.Background(), "bin/key", want, backend.Meta{}))
	got, _, err := b.Get(context.Background(), "bin/key")
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestNamesOutsideTheAlphabetAreRefused(t *testing.T) {
	srv := newSMFake(t)
	ak, sk := bkAWSCreds()
	b, err := awssm.Open(context.Background(), awssm.Options{Region: "us-east-1", AccessKey: ak, SecretKey: sk, Endpoint: srv.URL})
	require.NoError(t, err)
	for _, p := range []string{"", "has space", "semi;colon", strings.Repeat("a", 513)} {
		_, _, err := b.Get(context.Background(), p)
		require.Error(t, err)
		require.NotErrorIs(t, err, backend.ErrNotFound)
	}
}

// TestLiveCompliance runs against LocalStack or moto in CI
// (.github/workflows/backends-live.yml), or a real account:
//
//	KEYLATCH_E2E_AWS_SM_ENDPOINT=http://127.0.0.1:4566 KEYLATCH_E2E_AWS_SM_ACCESS_KEY_ID=test \
//	KEYLATCH_E2E_AWS_SM_SECRET_ACCESS_KEY=test go test ./internal/backend/awssm -run Live
//
// Only KEYLATCH_E2E_* variables are read, so it cannot use a developer's
// own AWS profile by accident.
func TestLiveCompliance(t *testing.T) {
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:  "aws-sm",
		Env: []string{"KEYLATCH_E2E_AWS_SM_ACCESS_KEY_ID", "KEYLATCH_E2E_AWS_SM_SECRET_ACCESS_KEY"},
		Open: func(t *testing.T) backend.Backend {
			region := os.Getenv("KEYLATCH_E2E_AWS_SM_REGION")
			if region == "" {
				region = "us-east-1"
			}
			b, err := awssm.Open(context.Background(), awssm.Options{
				Region:      region,
				AccessKey:   os.Getenv("KEYLATCH_E2E_AWS_SM_ACCESS_KEY_ID"),
				SecretKey:   os.Getenv("KEYLATCH_E2E_AWS_SM_SECRET_ACCESS_KEY"),
				Endpoint:    os.Getenv("KEYLATCH_E2E_AWS_SM_ENDPOINT"),
				ForceDelete: os.Getenv("KEYLATCH_E2E_AWS_SM_FORCE_DELETE") == "1",
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
