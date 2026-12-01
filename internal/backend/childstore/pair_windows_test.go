//go:build windows

package childstore

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/backend"
)

func TestPairChildEndIsPrivateAndServes(t *testing.T) {
	conn, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	var flags uint32
	if err := handleFlags(child, &flags); err != nil {
		t.Fatal(err)
	}
	if flags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatal("the child's end is inheritable before the start")
	}
	restore, err := Inheritable(child)
	if err != nil {
		t.Fatal(err)
	}
	_ = handleFlags(child, &flags)
	if flags&windows.HANDLE_FLAG_INHERIT == 0 {
		t.Fatal("Inheritable did not mark the handle")
	}
	restore()
	_ = handleFlags(child, &flags)
	if flags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatal("restore did not make the handle private again")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, conn, fakeSource{})
	// FromEnv takes ownership of the handle it is given, as in the child, so
	// it gets a duplicate and the test's own file stays valid.
	var dup windows.Handle
	self := windows.CurrentProcess()
	if err := windows.DuplicateHandle(self, windows.Handle(child.Fd()), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		t.Fatal(err)
	}
	st, ok, err := FromEnv(func(string) string { return fmt.Sprint(uintptr(dup)) })
	if err != nil || !ok {
		t.Fatalf("FromEnv: %v %v", ok, err)
	}
	defer st.Close()
	v, _, err := st.Get(ctx, "default/ai/demo/api_key")
	if err != nil || string(v) != childCanary {
		t.Fatalf("Get = %q %v", v, err)
	}
	if err := st.Set(ctx, "x", []byte("y"), backendMeta()); err == nil {
		t.Fatal("a write went through the child's store")
	}
}

func TestPairNameOpensNothing(t *testing.T) {
	conn, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer child.Close()
	name := conn.LocalAddr().String()
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("a second process end opened the store pipe")
	}
}

func TestFromEnvRefusesAPipeThatIsNotTheStore(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, _, err := FromEnv(func(string) string { return fmt.Sprint(r.Fd()) }); err == nil {
		t.Fatal("another pipe was taken for the store")
	}
}

func TestFromEnvRefusesANonPipeHandle(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := FromEnv(func(string) string { return fmt.Sprint(f.Fd()) }); err == nil {
		t.Fatal("a file handle was taken for the store")
	}
}

func backendMeta() backend.Meta { return backend.Meta{} }

var procGetHandleInformation = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")

func handleFlags(f *os.File, flags *uint32) error {
	r, _, err := procGetHandleInformation.Call(f.Fd(), uintptr(unsafe.Pointer(flags)))
	if r == 0 {
		return err
	}
	return nil
}

const childCanary = "canary-childstore-pair"

type fakeSource struct{}

func (fakeSource) Get(_ context.Context, p string) ([]byte, backend.Meta, error) {
	if p != "default/ai/demo/api_key" {
		return nil, backend.Meta{}, backend.ErrNotFound
	}
	return []byte(childCanary), backend.Meta{Path: p}, nil
}

func (fakeSource) List(context.Context, string) ([]backend.Entry, error) { return nil, nil }
func (fakeSource) ExpiresAt(context.Context, string) (*time.Time, error) { return nil, nil }
