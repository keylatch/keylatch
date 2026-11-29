package proxy

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestCheckCallerAuth_SessionAndStatic(t *testing.T) {
	var seen string
	session := func(r *http.Request, presented string) bool {
		seen = presented
		return presented == "good.session.token"
	}
	cases := []struct {
		name   string
		srv    *Server
		header string
		want   bool
	}{
		{"static basic", &Server{Token: "static-secret", SessionAuth: session}, basic("octo", "static-secret"), true},
		{"static bearer", &Server{Token: "static-secret", SessionAuth: session}, "Bearer static-secret", true},
		{"session basic", &Server{Token: "static-secret", SessionAuth: session}, basic("octo", "good.session.token"), true},
		{"session bearer", &Server{Token: "static-secret", SessionAuth: session}, "Bearer good.session.token", true},
		{"wrong", &Server{Token: "static-secret", SessionAuth: session}, basic("octo", "bad"), false},
		{"static disabled", &Server{Token: "static-secret", SessionAuth: session, DisableStaticToken: true}, basic("octo", "static-secret"), false},
		{"session only", &Server{SessionAuth: session, DisableStaticToken: true}, basic("octo", "good.session.token"), true},
		{"session only, empty", &Server{SessionAuth: session, DisableStaticToken: true}, "", false},
		{"session only, empty password", &Server{SessionAuth: session, DisableStaticToken: true}, basic("octo", ""), false},
		{"static only", &Server{Token: "static-secret"}, basic("octo", "good.session.token"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodConnect, "http://github.com:443", nil)
			if tc.header != "" {
				r.Header.Set(proxyAuthHeader, tc.header)
			}
			if got := tc.srv.checkCallerAuth(r); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	if strings.Contains(seen, "octo") {
		t.Fatal("the session check gets the password, not the user name")
	}
}

func TestServe_RefusesToRunOpenWithoutAnyCredential(t *testing.T) {
	s := &Server{Addr: "127.0.0.1:0", DisableStaticToken: true}
	if err := s.Serve(context.Background()); err == nil || !strings.Contains(err.Error(), "no session authentication") {
		t.Fatalf("got %v", err)
	}
	if s.Token != "" {
		t.Fatal("no static token is minted when it is disabled")
	}
}
