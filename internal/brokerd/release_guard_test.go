package brokerd

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/control"
)

func TestUntrustedWriters(t *testing.T) {
	const (
		read       = 0x1200a9 // read and execute
		modify     = 0x1301bf
		appendOnly = 0x4
		deleteKid  = 0x40
		writeDAC   = 0x40000
		genericAll = 0x10000000
	)
	users, system, admins := "S"+"-1-5-32-545", "S"+"-1-5-18", "S"+"-1-5-32-544"
	installer := "S" + "-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	cases := map[string]struct {
		entries []aclEntry
		want    []string
	}{
		"only the trusted accounts write": {[]aclEntry{{system, genericAll}, {admins, genericAll}, {installer, modify}, {users, read}}, nil},
		"users may modify":                {[]aclEntry{{system, genericAll}, {users, modify}}, []string{users}},
		"users may add files":             {[]aclEntry{{users, appendOnly}}, []string{users}},
		"users may delete a child":        {[]aclEntry{{users, deleteKid}}, []string{users}},
		"users may change the list":       {[]aclEntry{{users, writeDAC}}, []string{users}},
		"everyone has everything":         {[]aclEntry{{"S" + "-1-1-0", genericAll}}, []string{"S" + "-1-1-0"}},
		"a writer is named once":          {[]aclEntry{{users, modify}, {users, appendOnly}}, []string{users}},
		"read access only":                {[]aclEntry{{users, read}}, nil},
		"no entries":                      {nil, nil},
	}
	for name, tc := range cases {
		if got := untrustedWriters(tc.entries); strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestDenyLimiterKeepsABoundOnTheLog(t *testing.T) {
	var l denyLimiter
	now := time.Unix(1_800_000_000, 0)
	if ok, _ := l.allow("peer-a\x00reason", now); !ok {
		t.Fatal("the first refusal was not recorded")
	}
	if ok, _ := l.allow("peer-a\x00reason", now.Add(time.Second)); ok {
		t.Fatal("a repeat inside the period was recorded")
	}
	if ok, skipped := l.allow("peer-a\x00reason", now.Add(denyEvery)); !ok || skipped != 1 {
		t.Fatalf("after the period: recorded %v, skipped %d", ok, skipped)
	}
	// Many peers cannot fill the log between them.
	written := 0
	later := now.Add(10 * denyEvery)
	for i := 0; i < 5*denyCeiling; i++ {
		if ok, _ := l.allow(strings.Repeat("p", 1+i)+"\x00reason", later); ok {
			written++
		}
	}
	if written != denyCeiling {
		t.Fatalf("%d refusals written in one period, want %d", written, denyCeiling)
	}
	if ok, _ := l.allow("another\x00reason", later.Add(denyEvery)); !ok {
		t.Fatal("the next period did not start afresh")
	}
}

// A process that never stops asking cannot grow the limiter: the count kept for
// one refusal and the number of refusals counted are both bounded.
func TestDenyLimiterBoundsWhatItRemembers(t *testing.T) {
	var l denyLimiter
	now := time.Unix(1_800_000_000, 0)
	l.allow("one\x00r", now)
	for i := 0; i < 3*denyDropCap; i++ {
		l.allow("one\x00r", now.Add(time.Second))
	}
	if got := l.dropped["one\x00r"]; got != denyDropCap {
		t.Fatalf("dropped count = %d, want it capped at %d", got, denyDropCap)
	}
	// Past the ceiling of one period, new peers are dropped without being counted
	// beyond the table's bound.
	later := now.Add(10 * denyEvery)
	for i := 0; i < 5*denyKeys; i++ {
		l.allow(strings.Repeat("q", 1+i)+"\x00r", later)
	}
	if len(l.dropped) > denyKeys+denyCeiling {
		t.Fatalf("%d refusals are being counted, want at most about %d", len(l.dropped), denyKeys)
	}
}

func TestServiceCallerNamesItsPeerNotItsConnection(t *testing.T) {
	a := serviceCaller{ServiceSIDs: []string{ServiceSID("a")}}
	b := serviceCaller{ServiceSIDs: []string{ServiceSID("b")}}
	if a.peer() == b.peer() || a.peer() == (serviceCaller{UID: 1000}).peer() {
		t.Fatal("two peers share a refusal key")
	}
	if (serviceCaller{UID: 1000, Cgroup: "/x"}).peer() != (serviceCaller{UID: 1000, Cgroup: "/y"}).peer() {
		t.Fatal("one account's refusals are keyed apart")
	}
}

// A peer the identifier marks service-only is served the release and nothing
// else, however the daemon decides which accounts may use it.
func TestServiceOnlyPeerIsRoutedBeforeTheAllowList(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.Allow = func(uint32) bool { return true }
		c.Identify = func(control.Conn) (*Identity, error) {
			return &Identity{UID: 1000, PID: 4242, Start: "1", ServiceOnly: true, pin: okPin{}}, nil
		}
	})
	server, client := connPair()
	defer client.Close()
	done := make(chan struct{})
	go func() { defer close(done); h.srv.handle(context.Background(), server) }()
	b, _ := json.Marshal(brokerapi.Request{Op: brokerapi.OpSecretList})
	_, _ = client.Write(append(b, '\n'))
	line, err := bufio.NewReader(client).ReadString('\n')
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "may not use the broker") || strings.Contains(line, `"ok":true`) {
		t.Fatalf("a service-only peer was served another request: %s", line)
	}
	if strings.Contains(line, "1000") {
		t.Fatalf("the refusal names an account: %s", line)
	}
}

func TestServiceOnlyConnectionsAreCapped(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < serviceOnlyConns; i++ {
		if !h.srv.serviceConns.take(serviceOnlyConns) {
			t.Fatalf("slot %d was refused under the cap", i)
		}
	}
	// Another server has its own slots.
	if other := newHarness(t, nil); !other.srv.serviceConns.take(serviceOnlyConns) {
		t.Fatal("one server's connections used up another's slots")
	}
	server, client := connPair()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.srv.serveServiceOnly(context.Background(), server, &Identity{ServiceOnly: true, pin: okPin{}})
	}()
	line, err := bufio.NewReader(client).ReadString('\n')
	<-done
	if err != nil || !strings.Contains(line, "busy") {
		t.Fatalf("a connection over the cap = %q, %v", line, err)
	}
}
