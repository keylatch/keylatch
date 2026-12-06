//go:build unix

package childstore

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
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

// The child's descriptor reads and lists; every write, in any form, is refused.
func TestDescriptorIsReadOnly(t *testing.T) {
	conn, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	go Serve(context.Background(), conn, fakeSource{})
	peer, err := net.FileConn(child)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	for _, op := range []string{"set", "delete", "set_meta", "put"} {
		if _, err := peer.Write([]byte(`{"op":"` + op + `","path":"default/ai/demo/api_key","value":"eA=="}` + "\n")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, err := peer.Read(buf)
		if err != nil || !strings.Contains(string(buf[:n]), `"ok":false`) || !strings.Contains(string(buf[:n]), "unknown operation") {
			t.Fatalf("%s: reply = %q %v", op, buf[:n], err)
		}
	}
}

const (
	helperRole = "KEYLATCH_CHILDSTORE_TEST_ROLE"
	roleChild  = "child"
	roleGrand  = "grandchild"
	grandOpen  = "sockets-open:"
	childReads = "child-read:"
)

// The test binary stands in for both processes: the child the daemon starts and
// the program that child starts. The child can read the store; the program it
// starts inherits no descriptor to it.
func TestMain(m *testing.M) {
	switch os.Getenv(helperRole) {
	case roleChild:
		os.Exit(runHelperChild())
	case roleGrand:
		fmt.Println(grandOpen, openSockets())
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func openSockets() int {
	n := 0
	for fd := 3; fd < 256; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK {
			n++
		}
	}
	return n
}

func runHelperChild() int {
	st, ok, err := FromEnv(os.Getenv)
	if err != nil || !ok {
		fmt.Println("no store", err)
		return 1
	}
	v, _, err := st.Get(context.Background(), "default/ai/demo/api_key")
	fmt.Println(childReads, len(v) > 0, err)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), helperRole+"="+roleGrand)
	out, err := cmd.Output()
	if err != nil {
		fmt.Println("grandchild:", err)
		return 1
	}
	fmt.Print(string(out))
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

	// The daemon passes the socket as the child's first extra file.
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), helperRole+"="+roleChild, EnvFD+"=3")
	cmd.ExtraFiles = []*os.File{child}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), childReads+" true <nil>") {
		t.Fatalf("the child could not read through the descriptor:\n%s", out)
	}
	if !strings.Contains(string(out), grandOpen+" 0") {
		t.Fatalf("the program the child started still holds a socket:\n%s", out)
	}
}
