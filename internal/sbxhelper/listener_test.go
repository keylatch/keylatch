package sbxhelper

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

const tcpSample = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1EC6 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0 100 0 0 10 0
   1: 0100007F:1EC6 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0 100 0 0 10 0
   2: 0200007F:1EC6 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 33333 1 0 100 0 0 10 0
   3: 00000000:1EC6 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 44444 1 0 100 0 0 10 0
   4: 0100007F:1EC7 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1003        0 55555 1 0 100 0 0 10 0
`

func TestParseListenersFindsTheOwnersOfTheListeningPort(t *testing.T) {
	got := parseListeners(tcpSample, net.ParseIP("127.0.0.1"), 0x1EC6)
	if !reflect.DeepEqual(got, []int{1000, 1002}) {
		t.Fatalf("uids = %v", got)
	}
	tcp6 := "  sl  local_address rem_address st tx rx tr tm retr uid\n   0: 00000000000000000000000001000000:1EC6 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1004 0 1 1 0\n   1: 00000000000000000000000000000000:1EC6 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1005 0 1 1 0\n"
	if got := parseListeners(tcp6, net.ParseIP("::1"), 0x1EC6); !reflect.DeepEqual(got, []int{1004, 1005}) {
		t.Fatalf("tcp6 uids = %v", got)
	}
}

func TestFetchSendsNoTokenToAPortAnotherUserOwns(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	t.Cleanup(srv.Close)
	prev := listenerUIDs
	listenerUIDs = func(string, string) []int { return []int{os.Getuid() + 1} }
	t.Cleanup(func() { listenerUIDs = prev })

	got, err := Fetch(context.Background(), nil, srv.URL+"/mint/github", "box", grant)
	f, ok := err.(*Failure)
	if !ok || got != "" || called || f.Kind != KindGateway || strings.Contains(f.Reason, "gw-token") {
		t.Fatalf("got %q, %v, called %v", got, err, called)
	}
}

func TestFetchAcceptsOurOwnListener(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the owner of a socket is read from /proc")
	}
	ep, calls := gatewayReplying(t, 200, `{"token":"`+secretValue+`","repository":"octo/app"}`)
	got, err := Fetch(context.Background(), nil, ep, "box", grant)
	if err != nil || got != secretValue || *calls != 1 {
		t.Fatalf("got %q, %v", got, err)
	}
	u := strings.TrimPrefix(ep, "http://")
	host, port, _ := net.SplitHostPort(strings.TrimSuffix(u, "/mint/github"))
	if uids := osListenerUIDs(host, port); len(uids) == 0 || uids[0] != os.Getuid() {
		t.Fatalf("a socket this process listens on is owned by %v", uids)
	}
}
