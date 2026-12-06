//go:build unix

package brokerd

import (
	"encoding/json"
	"testing"

	"github.com/keylatch/keylatch/internal/control"
)

func controlRequest(t *testing.T, p *partition, peer control.Peer, req control.Request) control.Response {
	t.Helper()
	server, client := pair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.ctl.ServeConn(t.Context(), server, peer)
	}()
	if err := json.NewEncoder(client).Encode(req); err != nil {
		t.Fatal(err)
	}
	var response control.Response
	if err := json.NewDecoder(client).Decode(&response); err != nil {
		t.Fatal(err)
	}
	<-done
	return response
}
