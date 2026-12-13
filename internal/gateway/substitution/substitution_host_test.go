package substitution_test

import (
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/keylatch/keylatch/internal/gateway/substitution"
)

func TestCheckRequest_HostHeaderDecisions(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		fwd     string
		blocked bool
	}{
		{"gateway loopback ipv4", "127.0.0.1:7878", "", false},
		{"gateway localhost", "localhost:7878", "", false},
		{"upstream host with port", "API.Example.Test:443", "", false},
		{"foreign host", "attacker.example:443", "", true},
		{"forwarded host matches upstream", "127.0.0.1", "api.example.test:443", false},
		{"forwarded host differs", "127.0.0.1", "attacker.example", true},
		{"non-numeric port suffix is not stripped", "api.example.test:abc", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/x/y", nil)
			r.Host = tc.host
			if tc.fwd != "" {
				r.Header.Set("X-Forwarded-Host", tc.fwd)
			}
			kind, err := substitution.CheckRequest(r, "api.example.test", nil, false, "")
			if tc.blocked {
				if !errors.Is(err, substitution.ErrSubstitutionBlocked) || kind != "host_override" {
					t.Fatalf("want host_override block, got kind=%q err=%v", kind, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected block kind=%q err=%v", kind, err)
			}
		})
	}
}

func TestCheckRequest_NoUpstreamHostSkipsHostChecks(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/x/y", nil)
	r.Host = "attacker.example"
	r.Header.Set("X-Forwarded-Host", "attacker.example")
	if kind, err := substitution.CheckRequest(r, "", nil, false, ""); err != nil {
		t.Fatalf("kind=%q err=%v", kind, err)
	}
}

func TestCheckRequest_OwnAddressHost(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		fwd     string
		own     string
		blocked bool
	}{
		{"own address", "172.30.0.2:7878", "", "172.30.0.2:7878", false},
		{"own ipv6 address", "[fd00::2]:7878", "", "[fd00::2]:7878", false},
		{"ipv6 spelled differently", "[FD00:0::2]:7878", "", "[fd00::2]:7878", false},
		{"other ip", "172.30.0.3:7878", "", "172.30.0.2:7878", true},
		{"other port", "172.30.0.2:7879", "", "172.30.0.2:7878", true},
		{"no port", "172.30.0.2", "", "172.30.0.2:7878", true},
		{"name", "gateway.internal:7878", "", "172.30.0.2:7878", true},
		{"wildcard host", "0.0.0.0:7878", "", "0.0.0.0:7878", true},
		{"wildcard own address", "172.30.0.2:7878", "", "0.0.0.0:7878", true},
		{"name as own address", "localhost.example:7878", "", "localhost.example:7878", true},
		{"prefix of own address", "172.30.0.22:7878", "", "172.30.0.2:7878", true},
		{"suffix on own address", "172.30.0.2.evil.test:7878", "", "172.30.0.2:7878", true},
		{"no own address", "172.30.0.2:7878", "", "", true},
		{"forwarded host with own address", "172.30.0.2:7878", "attacker.example", "172.30.0.2:7878", true},
		{"forwarded host is own address", "172.30.0.2:7878", "172.30.0.2:7878", "172.30.0.2:7878", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/x/y", nil)
			r.Host = tc.host
			if tc.fwd != "" {
				r.Header.Set("X-Forwarded-Host", tc.fwd)
			}
			kind, err := substitution.CheckRequest(r, "api.example.test", nil, false, tc.own)
			if tc.blocked != (err != nil) {
				t.Fatalf("blocked=%v, got kind=%q err=%v", tc.blocked, kind, err)
			}
		})
	}
}
