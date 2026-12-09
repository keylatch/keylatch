// Command openrouter is a stand-in for the OpenRouter API for tests. It
// answers GET /api/v1/models with 200 only for the key in STUB_KEY and never
// echoes the key back. Its certificate comes from the files in STUB_TLS.
//
// It is never shipped in a release image.
package main

import (
	"crypto/subtle"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func main() {
	key := os.Getenv("STUB_KEY")
	if key == "" {
		log.Fatal("STUB_KEY is required")
	}
	dir := os.Getenv("STUB_TLS")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/models", func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + key
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
			http.Error(w, `{"error":"stub: wrong or missing key"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[],"stub":"received-the-expected-key"}`))
	})
	srv := &http.Server{Addr: ":443", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServeTLS(filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "leaf.key")))
}
