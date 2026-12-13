//go:build windows

package winsec

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pageSize     = 4096
	faultEnvName = "WINSEC_TEST_NAIVE_COPY"
)

// guardedSD places a 32-byte owner-only self-relative descriptor so that it
// ends exactly at the last byte of a committed page that is followed by a
// PAGE_NOACCESS page. Any read past the descriptor faults.
func guardedSD(t *testing.T) (*windows.SECURITY_DESCRIPTOR, []byte) {
	t.Helper()
	src, err := SecurityDescriptorFromString("O:SY")
	if err != nil {
		t.Fatal(err)
	}
	n := int(src.Length())
	if n >= int(unsafe.Sizeof(windows.SECURITY_DESCRIPTOR{})) {
		t.Fatalf("descriptor is %d bytes; the guard test needs one shorter than the Go struct", n)
	}
	base, err := windows.VirtualAlloc(0, 2*pageSize, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = windows.VirtualFree(base, 0, windows.MEM_RELEASE) })
	var old uint32
	if err := windows.VirtualProtect(base+pageSize, pageSize, windows.PAGE_NOACCESS, &old); err != nil {
		t.Fatal(err)
	}
	p := *(*unsafe.Pointer)(unsafe.Pointer(&base))
	page := unsafe.Slice((*byte)(p), pageSize)
	want := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(src)), n)...)
	copy(page[pageSize-n:], want)
	return (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&page[pageSize-n])), want
}

// naiveCopy is the copy x/sys performs: at least sizeof(SECURITY_DESCRIPTOR)
// bytes, whatever the descriptor's own length.
func naiveCopy(sd *windows.SECURITY_DESCRIPTOR) []byte {
	n := max(int(sd.Length()), int(unsafe.Sizeof(windows.SECURITY_DESCRIPTOR{})))
	return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(sd)), n)...)
}

func TestCopySelfRelativeStaysInsideShortDescriptor(t *testing.T) {
	sd, want := guardedSD(t)
	got := copySelfRelative(sd)
	if g := unsafe.Slice((*byte)(unsafe.Pointer(got)), len(want)); string(g) != string(want) {
		t.Fatalf("copy = %x, want %x", g, want)
	}
	if got.Length() != uint32(len(want)) {
		t.Fatalf("copied length = %d, want %d", got.Length(), len(want))
	}
}

// The x/sys copy reads past the end of the same descriptor and crashes the
// process, so it runs in a child.
func TestNaiveCopyFaultsOnShortDescriptor(t *testing.T) {
	if os.Getenv(faultEnvName) == "1" {
		sd, _ := guardedSD(t)
		naiveCopy(sd)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNaiveCopyFaultsOnShortDescriptor$")
	cmd.Env = append(os.Environ(), faultEnvName+"=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("naive copy did not fault:\n%s", out)
	}
	// The child must have died of the access violation, not of anything else.
	if !bytes.Contains(out, []byte("0xc0000005")) && !bytes.Contains(out, []byte("unexpected fault address")) {
		t.Fatalf("the child failed without the access violation:\n%s", out)
	}
}

func TestSecurityDescriptorFromString(t *testing.T) {
	const sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	sd, err := SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	if got := sd.String(); got != sddl {
		t.Fatalf("round trip = %q, want %q", got, sddl)
	}
	if _, err := SecurityDescriptorFromString("not sddl"); err == nil {
		t.Fatal("invalid SDDL accepted")
	}
}

func TestGetNamedSecurityInfo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if sd == nil {
		t.Fatal("nil descriptor for an existing file")
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsValid() {
		t.Fatalf("owner = %v, %v", owner, err)
	}
	dacl, err := GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || dacl == nil {
		t.Fatalf("dacl query = %v, %v", dacl, err)
	}
	if _, err := GetNamedSecurityInfo(filepath.Join(path, "missing"), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestGetSecurityInfo(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := windows.Handle(f.Fd())
	sd, err := GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsValid() {
		t.Fatalf("owner = %v, %v", owner, err)
	}
	named, err := GetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := named.Owner()
	if !owner.Equals(other) {
		t.Fatalf("handle owner %v != path owner %v", owner, other)
	}
	// Not windows.InvalidHandle: that value is the current process's pseudo-handle.
	if _, err := GetSecurityInfo(0, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); err == nil {
		t.Fatal("invalid handle accepted")
	}
}
