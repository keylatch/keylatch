//go:build unix

package childstore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/vault/meta"
)

func TestStoreNameComesFromTheParentAndDefaultsToBroker(t *testing.T) {
	conn, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go Serve(ctx, conn, fakeSource{})

	lookup := func(name string) string {
		switch name {
		case EnvFD:
			return fmt.Sprint(child.Fd())
		case EnvName:
			return "file"
		}
		return ""
	}
	st, ok, err := FromEnv(lookup)
	if err != nil || !ok {
		t.Fatalf("FromEnv: %v %v", ok, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if st.Name() != "file" {
		t.Fatalf("Name = %q, want the backend the parent reads", st.Name())
	}
	metas, err := st.ListMeta(context.Background(), "default/ai/demo/api_")
	if err != nil || len(metas) != 1 || metas[0].Backend != "file" {
		t.Fatalf("metas = %+v, %v; want the parent's backend name", metas, err)
	}

	if got := connect(t, fakeSource{}).Name(); got != "broker" {
		t.Fatalf("without the name variable Name = %q, want broker", got)
	}
}

// The child's store refuses every write method, and the server behind the descriptor answers only the
// read operations: a child that speaks the protocol by hand gets nothing more.
func TestDescriptorIsReadOnly(t *testing.T) {
	st := connect(t, fakeSource{})
	ctx := context.Background()
	writes := map[string]error{
		"Set":             st.Set(ctx, "default/ai/demo/api_key", []byte("x"), backend.Meta{}),
		"Delete":          st.Delete(ctx, "default/ai/demo/api_key"),
		"SetMeta":         st.SetMeta(ctx, "default/ai/demo/api_key", meta.Meta{}),
		"SetVersioned":    st.SetVersioned(ctx, "default/ai/demo/api_key", 1, []byte("x")),
		"DeleteVersioned": st.DeleteVersioned(ctx, "default/ai/demo/api_key", 1),
	}
	for name, err := range writes {
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if !errors.Is(writes["Set"], ErrReadOnly) || !errors.Is(writes["Delete"], ErrReadOnly) {
		t.Errorf("Set and Delete must say the store is read-only: %v, %v", writes["Set"], writes["Delete"])
	}
	if v, _, err := st.Get(ctx, "default/ai/demo/api_key"); err != nil || string(v) != childCanary {
		t.Fatalf("the value changed or the read broke: %q %v", v, err)
	}

	conn, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	go Serve(ctx, conn, fakeSource{})
	peer, err := net.FileConn(child)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	ask := func(op string) string {
		t.Helper()
		if _, err := peer.Write([]byte(`{"op":"` + op + `","path":"default/ai/demo/api_key","prefix":"default/","value":"eA=="}` + "\n")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := peer.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	for _, op := range []string{"get", "list", "list_meta"} {
		if reply := ask(op); !strings.Contains(reply, `"ok":true`) {
			t.Errorf("the read operation %q was refused: %s", op, reply)
		}
	}
	for _, op := range []string{"set", "delete", "set_meta", "put", "set_versioned", "delete_versioned", "rotate", "write", ""} {
		if reply := ask(op); !strings.Contains(reply, `"ok":false`) || !strings.Contains(reply, "unknown operation") {
			t.Errorf("operation %q: reply = %s", op, reply)
		}
	}
}

// A name the parent sends counts only when it is a known backend's canonical name.
func TestStoreNameIsValidated(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"file", "file"},
		{"keychain", "keychain"},
		{"op", "op"},
		{"", "broker"},
		{"FILE", "broker"},
		{"not-a-backend", "broker"},
		{"file\nadmin", "broker"},
		{"../../etc", "broker"},
	} {
		_, child, err := Pair()
		if err != nil {
			t.Fatal(err)
		}
		st, ok, err := FromEnv(func(k string) string {
			switch k {
			case EnvFD:
				return fmt.Sprint(child.Fd())
			case EnvName:
				return tc.name
			}
			return ""
		})
		if err != nil || !ok {
			t.Fatalf("FromEnv: %v %v", ok, err)
		}
		if st.Name() != tc.want {
			t.Errorf("name %q gave %q, want %q", tc.name, st.Name(), tc.want)
		}
		_ = st.Close()
	}
}

const (
	helperRole = "KEYLATCH_CHILDSTORE_TEST_ROLE"
	roleChild  = "child"
	roleGrand  = "grandchild"
	grandOpen  = "store-sockets-open:"
	childHolds = "child-holds-store:"
	childReads = "child-read:"
	// storeIdentity carries the device and inode of the child's end of the pair, so the processes
	// look for that socket and no other: a process may inherit sockets from whatever started the
	// test (the macOS runners pass some on), and those are not the store.
	storeIdentity = "KEYLATCH_CHILDSTORE_TEST_SOCKET"
)

// The test binary stands in for both processes: the child the daemon starts and
// the program that child starts. The child can read the store; the program it
// starts inherits no descriptor to it.
func TestMain(m *testing.M) {
	switch os.Getenv(helperRole) {
	case roleChild:
		os.Exit(runHelperChild())
	case roleGrand:
		fmt.Println(grandOpen, storeSockets())
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// socketIdentity is the device and inode of the socket at fd, as storeIdentity carries it.
func socketIdentity(fd int) (string, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return "", false
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), true
}

// storeSockets counts the descriptors of this process that are the child's end of the pair.
func storeSockets() int {
	want := os.Getenv(storeIdentity)
	n := 0
	for fd := 0; fd < 1024; fd++ {
		if id, ok := socketIdentity(fd); ok && id == want {
			n++
		}
	}
	return n
}

func runHelperChild() int {
	// The control: this process finds the store socket by its identity, so a zero from the
	// program it starts means that program has no descriptor to it.
	fmt.Println(childHolds, storeSockets())
	// The program this child starts comes first, before the child touches the store at all.
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), helperRole+"="+roleGrand)
	out, err := cmd.Output()
	if err != nil {
		fmt.Println("grandchild:", err)
		return 1
	}
	fmt.Print(string(out))

	st, ok, err := FromEnv(os.Getenv)
	if err != nil || !ok {
		fmt.Println("no store", err)
		return 1
	}
	v, _, err := st.Get(context.Background(), "default/ai/demo/api_key")
	fmt.Println(childReads, len(v) > 0, err)
	return 0
}

func TestGrandchildDoesNotInheritTheDescriptor(t *testing.T) {
	conn, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go Serve(ctx, conn, fakeSource{})

	childID, ok := socketIdentity(int(child.Fd()))
	if !ok {
		t.Fatal("the child's end of the pair is not a socket")
	}
	// The other end must differ, or the identity would not tell one socket from another.
	raw, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	brokerID := ""
	if err := raw.Control(func(fd uintptr) { brokerID, _ = socketIdentity(int(fd)) }); err != nil {
		t.Fatal(err)
	}
	if brokerID == "" || brokerID == childID {
		t.Fatalf("the ends of the pair have the identities %q and %q, which do not tell the child's end apart", brokerID, childID)
	}

	// The daemon passes the socket as the child's first extra file.
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), helperRole+"="+roleChild, EnvFD+"=3", storeIdentity+"="+childID)
	cmd.ExtraFiles = []*os.File{child}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), childReads+" true <nil>") {
		t.Fatalf("the child could not read through the descriptor:\n%s", out)
	}
	if !strings.Contains(string(out), childHolds+" 1\n") {
		t.Fatalf("the child does not find the store socket by its identity %s, so the program it started proves nothing:\n%s", childID, out)
	}
	if !strings.Contains(string(out), grandOpen+" 0\n") {
		t.Fatalf("the program the child started holds the store socket %s:\n%s", childID, out)
	}
}
