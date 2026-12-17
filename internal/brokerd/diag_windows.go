package brokerd

import (
	"fmt"
	"os"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

func diagOpen(path string) {
	p, _ := windows.UTF16PtrFromString(path)
	for _, a := range []uint32{windows.READ_CONTROL, windows.WRITE_DAC, windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE, windows.READ_CONTROL | windows.WRITE_DAC, windows.WRITE_OWNER, windows.GENERIC_READ} {
		for _, fl := range []uint32{windows.FILE_FLAG_BACKUP_SEMANTICS, windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT} {
			h, err := windows.CreateFile(p, a, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, fl, 0)
			fmt.Fprintf(os.Stderr, "diag open access=%#x flags=%#x err=%v\n", a, fl, err)
			if err == nil {
				_ = windows.CloseHandle(h)
			}
		}
	}
	t := windows.GetCurrentProcessToken()
	if u, err := t.GetTokenUser(); err == nil {
		fmt.Fprintf(os.Stderr, "diag token user %s\n", u.User.Sid)
	}
	if g, err := t.GetTokenPrimaryGroup(); err == nil {
		fmt.Fprintf(os.Stderr, "diag token primary group %s\n", g.PrimaryGroup)
	}
	admins, _ := windows.StringToSid(sidAdminsGroup)
	m, err := t.IsMember(admins)
	fmt.Fprintf(os.Stderr, "diag member of BA %v %v\n", m, err)
	var n uint32
	_ = windows.GetTokenInformation(t, windows.TokenElevationType, nil, 0, &n)
	b := make([]byte, n)
	if err := windows.GetTokenInformation(t, windows.TokenElevationType, &b[0], n, &n); err == nil {
		fmt.Fprintf(os.Stderr, "diag elevation type %d\n", *(*uint32)(unsafe.Pointer(&b[0])))
	}
	if gs, err := t.GetTokenGroups(); err == nil {
		for _, g := range gs.AllGroups() {
			if g.Sid.String() == sidAdminsGroup {
				fmt.Fprintf(os.Stderr, "diag BA attributes %#x\n", g.Attributes)
			}
		}
	}
	out, _ := exec.Command("whoami", "/priv", "/fo", "csv", "/nh").CombinedOutput()
	fmt.Fprintf(os.Stderr, "diag privs\n%s\n", out)
	var tt windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tt); err == nil {
		fmt.Fprintf(os.Stderr, "diag THREAD TOKEN PRESENT\n")
		_ = tt.Close()
	}
	if os.Getenv("DIAG_ONCE") == "" {
		fmt.Fprintf(os.Stderr, "diag done\n")
	}
}
