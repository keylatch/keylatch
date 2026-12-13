//go:build windows && keylatch_ci_presence

package winprompt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"
)

// These tests set owners and access lists, which needs an elevated
// administrator, as the broker CI runner is.

const adminOnlySDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// answerDir makes a directory holding answer, both with the access list sddl.
func answerDir(t *testing.T, sddl, answer string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), testAnswerDirName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testAnswerFile), []byte(answer), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, testAnswerFile), dir} {
		setSecurity(t, p, sddl)
	}
	return dir
}

func setSecurity(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := winsec.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner != nil {
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil); err != nil {
		t.Fatalf("set the access list of %s: %v", path, err)
	}
}

type fixedPrompter struct{ asked bool }

func (f *fixedPrompter) Prompt(context.Context, string, string) ([]byte, error) {
	f.asked = true
	return []byte("typed"), nil
}

func TestTestAnswerIsReadWhenOnlySystemAndAdministratorsControlIt(t *testing.T) {
	fb := &fixedPrompter{}
	pw, err := testAnswer{dir: answerDir(t, adminOnlySDDL, "s3cret\r\n"), fallback: fb}.Prompt(context.Background(), "", "")
	if err != nil || string(pw) != "s3cret" || fb.asked {
		t.Fatalf("Prompt = %q, %v (fallback asked: %v)", pw, err, fb.asked)
	}
}

func TestNoTestAnswerAsksThePerson(t *testing.T) {
	fb := &fixedPrompter{}
	pw, err := testAnswer{dir: filepath.Join(t.TempDir(), "absent"), fallback: fb}.Prompt(context.Background(), "", "")
	if err != nil || string(pw) != "typed" || !fb.asked {
		t.Fatalf("Prompt = %q, %v (fallback asked: %v)", pw, err, fb.asked)
	}
}

// An answer that someone other than SYSTEM and Administrators could have
// written or replaced is refused, and the person is not asked instead.
func TestTestAnswerIsRefusedWhenOthersControlIt(t *testing.T) {
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := self.User.Sid.String()
	for name, setup := range map[string]func(t *testing.T) string{
		"users may write the file": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			setSecurity(t, filepath.Join(dir, testAnswerFile), "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)")
			return dir
		},
		"everyone may read the file": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			setSecurity(t, filepath.Join(dir, testAnswerFile), "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)")
			return dir
		},
		"the directory lets users add files": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			setSecurity(t, dir, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x2;;;BU)")
			return dir
		},
		"the file is owned by a user": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			setSecurity(t, filepath.Join(dir, testAnswerFile), "O:"+me+"D:P(A;;FA;;;SY)(A;;FA;;;BA)")
			return dir
		},
		"the directory is owned by a user": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			setSecurity(t, dir, "O:"+me+"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
			return dir
		},
		"the file has a second name": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			if err := os.Link(filepath.Join(dir, testAnswerFile), filepath.Join(t.TempDir(), "other")); err != nil {
				t.Fatal(err)
			}
			return dir
		},
		"the file has no access list": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			setSecurity(t, filepath.Join(dir, testAnswerFile), "O:BAD:NO_ACCESS_CONTROL")
			return dir
		},
		"the directory passes an entry for users down": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			setSecurity(t, dir, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FR;;;BU)")
			return dir
		},
		"the file is a link": func(t *testing.T) string {
			dir := answerDir(t, adminOnlySDDL, "s3cret")
			target := filepath.Join(dir, "target")
			if err := os.Rename(filepath.Join(dir, testAnswerFile), target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, testAnswerFile)); err != nil {
				t.Fatal(err)
			}
			return dir
		},
		"the directory is a link": func(t *testing.T) string {
			link := filepath.Join(t.TempDir(), testAnswerDirName)
			if err := os.Symlink(answerDir(t, adminOnlySDDL, "s3cret"), link); err != nil {
				t.Fatal(err)
			}
			return link
		},
	} {
		t.Run(name, func(t *testing.T) {
			fb := &fixedPrompter{}
			pw, err := testAnswer{dir: setup(t), fallback: fb}.Prompt(context.Background(), "", "")
			if !errors.Is(err, errTestAnswerUnsafe) || pw != nil || fb.asked {
				t.Fatalf("Prompt = %q, %v (fallback asked: %v), want it refused as unsafe", pw, err, fb.asked)
			}
		})
	}
}

// A deny entry only narrows access, so it does not make the answer unsafe.
// It denies Guests, which the runner's account is not in; denying Users would
// deny the runner itself, which is a member.
func TestTestAnswerWithADenyEntryIsRead(t *testing.T) {
	dir := answerDir(t, adminOnlySDDL, "s3cret")
	setSecurity(t, filepath.Join(dir, testAnswerFile), "O:BAD:P(D;;FA;;;BG)(A;;FA;;;SY)(A;;FA;;;BA)")
	pw, err := testAnswer{dir: dir, fallback: &fixedPrompter{}}.Prompt(context.Background(), "", "")
	if err != nil || string(pw) != "s3cret" {
		t.Fatalf("Prompt = %q, %v", pw, err)
	}
}

func TestEmptyTestAnswerIsRefused(t *testing.T) {
	fb := &fixedPrompter{}
	pw, err := testAnswer{dir: answerDir(t, adminOnlySDDL, "\r\n"), fallback: fb}.Prompt(context.Background(), "", "")
	if err == nil || pw != nil || fb.asked {
		t.Fatalf("Prompt = %q, %v (fallback asked: %v), want it refused", pw, err, fb.asked)
	}
}
