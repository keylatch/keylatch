package brokerd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// chmodOwn stands for the system's ownership, which an unprivileged test cannot set.
func chmodOwn(owned *[]string) func(string) error {
	return func(p string) error {
		if owned != nil {
			*owned = append(*owned, p)
		}
		return os.Chmod(p, 0o755)
	}
}

func writeSource(t *testing.T, dir, name, body string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o700))
	return p
}

func TestReadProgramHashesTheBytesItReads(t *testing.T) {
	p := writeSource(t, t.TempDir(), "keylatch", "program bytes")
	img, err := readProgram(p)
	require.NoError(t, err)
	assert.Equal(t, []byte("program bytes"), img.data)
	assert.Equal(t, sha256.Sum256([]byte("program bytes")), img.sum)
}

func TestReadProgramFollowsALinkToARegularFile(t *testing.T) {
	dir := t.TempDir()
	target := writeSource(t, filepath.Join(dir, "Cellar"), "keylatch", "real")
	link := filepath.Join(dir, "keylatch")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	img, err := readProgram(link)
	require.NoError(t, err)
	resolvedTarget, _ := filepath.EvalSymlinks(target)
	assert.Equal(t, resolvedTarget, img.from)
}

func TestReadProgramRefusesWhatIsNotARegularFile(t *testing.T) {
	dir := t.TempDir()
	_, err := readProgram(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")

	link := filepath.Join(t.TempDir(), "keylatch")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	_, err = readProgram(link)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")

	_, err = readProgram(filepath.Join(dir, "missing"))
	require.Error(t, err)
}

func TestPutCopiesWithModeAndReplacesTheTarget(t *testing.T) {
	src := writeSource(t, t.TempDir(), "keylatch", "new build")
	dest := filepath.Join(t.TempDir(), "libexec", "keylatch")
	require.NoError(t, os.MkdirAll(filepath.Dir(dest), 0o755))
	require.NoError(t, os.WriteFile(dest, []byte("old build"), 0o755))
	img, err := readProgram(src)
	require.NoError(t, err)
	var owned []string
	require.NoError(t, systemCopier{own: chmodOwn(&owned)}.put(dest, img))
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, "new build", string(got))
	info, err := os.Stat(dest)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
		assert.Zero(t, info.Mode().Perm()&0o022, "not writable by a group or others")
	}
	assert.Len(t, owned, 1, "the new file was given to the system before it replaced the target")
	entries, _ := os.ReadDir(filepath.Dir(dest))
	assert.Len(t, entries, 1, "no temporary file is left")
}

func TestPutRefusesACopyThatDoesNotReadBackAndLeavesNoTarget(t *testing.T) {
	src := writeSource(t, t.TempDir(), "keylatch", "the source bytes")
	dir := t.TempDir()
	dest := filepath.Join(dir, "keylatch")
	img, err := readProgram(src)
	require.NoError(t, err)
	c := systemCopier{own: chmodOwn(nil), write: func(f *os.File, data []byte) error {
		_, err := f.Write(append([]byte("tampered "), data...))
		return err
	}}
	err = c.put(dest, img)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not read back")
	assert.NoFileExists(t, dest)
	entries, _ := os.ReadDir(dir)
	assert.Empty(t, entries)
}

func TestPutRefusesAWriteThatFails(t *testing.T) {
	src := writeSource(t, t.TempDir(), "keylatch", "bytes")
	dir := t.TempDir()
	img, err := readProgram(src)
	require.NoError(t, err)
	c := systemCopier{own: chmodOwn(nil), write: func(*os.File, []byte) error { return errors.New("disk full") }}
	require.Error(t, c.put(filepath.Join(dir, "keylatch"), img))
	entries, _ := os.ReadDir(dir)
	assert.Empty(t, entries)
}

// macCopyInstaller is a Mac installer on a temporary root whose running keylatch
// is a user-owned file in another directory, with a keylatchd beside it.
func macCopyInstaller(t *testing.T) (*MacInstaller, string, *bytes.Buffer) {
	t.Helper()
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
		out: map[string]string{
			"dscl . -list /Users UniqueID":        "root 0\n",
			"dscl . -list /Groups PrimaryGroupID": "wheel 0\n",
		},
	}
	in := macInstaller(t, run, &fakeStore{})
	require.NoError(t, os.RemoveAll(filepath.Join(in.Root, "usr")))
	brew := filepath.Join(t.TempDir(), "bin")
	self := writeSource(t, brew, "keylatch", "keylatch build 1")
	writeSource(t, brew, "keylatchd", "keylatchd build 1")
	var out bytes.Buffer
	in.Self = func() (string, error) { return self, nil }
	in.SystemOwn = chmodOwn(nil)
	in.Out = &out
	return in, brew, &out
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	return string(b)
}

func TestMacInstallCopiesTheProgramsIntoTheSystemLocation(t *testing.T) {
	in, _, out := macCopyInstaller(t)
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	libexec := filepath.Join(in.Root, macLibexec)
	assert.Equal(t, "keylatchd build 1", readFile(t, filepath.Join(libexec, "keylatchd")))
	assert.Equal(t, "keylatch build 1", readFile(t, filepath.Join(libexec, "keylatch")))
	assert.Equal(t, "keylatch build 1", readFile(t, filepath.Join(in.Root, macBinDir, "keylatch")))
	assert.True(t, hasCopyMarker(libexec))
	if runtime.GOOS != "windows" {
		for _, p := range []string{filepath.Join(libexec, "keylatchd"), filepath.Join(libexec, "keylatch"), filepath.Join(in.Root, macBinDir, "keylatch")} {
			info, err := os.Stat(p)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), p)
		}
	}
	assert.Equal(t, 1, strings.Count(out.String(), "copied keylatch and keylatchd into /usr/local/libexec/keylatch and /usr/local/bin"), out.String())
	assert.Equal(t, 1, strings.Count(out.String(), "copied "))
}

func TestMacServiceDefinitionPointsAtTheCopies(t *testing.T) {
	in, _, _ := macCopyInstaller(t)
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	want := "/" + macLibexec
	for _, plist := range []string{macDaemonPlist, macAuthzPlist, macSandboxPlist} {
		assert.Contains(t, readFile(t, filepath.Join(in.Root, plist)), want+"/keylatch", plist)
	}
	assert.Contains(t, readFile(t, filepath.Join(in.Root, macDaemonPlist)), "<string>"+want+"/keylatchd</string>")
	program, err := in.DaemonPath(context.Background())
	require.NoError(t, err)
	assert.Equal(t, want+"/keylatchd", program)
}

func TestMacInstallCopiesNothingWhenTheRunningProgramIsTheSystemCopy(t *testing.T) {
	in, _, out := macCopyInstaller(t)
	libexec := filepath.Join(in.Root, macLibexec)
	self := writeSource(t, libexec, "keylatch", "packaged keylatch")
	writeSource(t, libexec, "keylatchd", "packaged keylatchd")
	in.Self = func() (string, error) { return self, nil }
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "packaged keylatchd", readFile(t, filepath.Join(libexec, "keylatchd")))
	assert.NotContains(t, out.String(), "copied ")
	assert.False(t, hasCopyMarker(libexec))
	assert.NoFileExists(t, filepath.Join(in.Root, macBinDir, "keylatch"))
}

func TestMacInstallRefusesASourceThatIsNotARegularFile(t *testing.T) {
	in, brew, _ := macCopyInstaller(t)
	in.Self = func() (string, error) { return brew, nil }
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")
	assert.NoFileExists(t, filepath.Join(in.Root, macLibexec, "keylatch"))

	link := filepath.Join(t.TempDir(), "keylatch")
	if err := os.Symlink(brew, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	in.Self = func() (string, error) { return link, nil }
	_, err = in.Install(context.Background())
	require.Error(t, err)
	assert.NoFileExists(t, filepath.Join(in.Root, macLibexec, "keylatch"))
}

func TestMacInstallRefusesACopyThatDoesNotReadBack(t *testing.T) {
	in, _, _ := macCopyInstaller(t)
	in.copyWrite = func(f *os.File, data []byte) error {
		_, err := f.Write(data[:len(data)-1])
		return err
	}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not read back")
	assert.NoFileExists(t, filepath.Join(in.Root, macLibexec, "keylatchd"))
	assert.NoFileExists(t, filepath.Join(in.Root, macLibexec, "keylatch"))
}

func TestMacUpgradeReplacesTheCopies(t *testing.T) {
	in, brew, _ := macCopyInstaller(t)
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	// brew upgrade puts new programs where the old ones were.
	writeSource(t, brew, "keylatch", "keylatch build 2")
	writeSource(t, brew, "keylatchd", "keylatchd build 2")
	_, err = in.Install(context.Background())
	require.NoError(t, err)
	libexec := filepath.Join(in.Root, macLibexec)
	assert.Equal(t, "keylatchd build 2", readFile(t, filepath.Join(libexec, "keylatchd")))
	assert.Equal(t, "keylatch build 2", readFile(t, filepath.Join(libexec, "keylatch")))
	assert.Equal(t, "keylatch build 2", readFile(t, filepath.Join(in.Root, macBinDir, "keylatch")))
}

func TestMacPurgeRemovesTheCopiesAndTheScanListsThem(t *testing.T) {
	in, _, root := macHost(t)
	libexec := filepath.Join(root, macLibexec)
	mkfile(t, root, macLibexec+"/keylatchd")
	mkfile(t, root, macLibexec+"/keylatch")
	mkfile(t, root, macBinDir+"/keylatch")
	require.NoError(t, writeCopyMarker(libexec))

	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	assert.Contains(t, left, Leftover{"program copy", "/" + macLibexec})
	assert.Contains(t, left, Leftover{"program copy", "/" + macBinDir + "/keylatch"})

	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Empty(t, res.Leftovers)
	assert.Equal(t, PurgeRemoved, statusOf(res, "program copy", "/"+macLibexec))
	assert.NoDirExists(t, libexec)
	assert.NoFileExists(t, filepath.Join(root, macBinDir, "keylatch"))
}

func TestMacPurgeLeavesProgramsAPackageInstalled(t *testing.T) {
	in, _, root := macHost(t)
	mkfile(t, root, macLibexec+"/keylatchd")
	mkfile(t, root, macLibexec+"/keylatch")
	mkfile(t, root, macBinDir+"/keylatch")

	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	assert.NotContains(t, kinds(left), "program copy")
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeMissing, statusOf(res, "program copy", "/"+macLibexec))
	assert.FileExists(t, filepath.Join(root, macLibexec, "keylatchd"))
	assert.FileExists(t, filepath.Join(root, macBinDir, "keylatch"))
}

// progHost is a Windows host that can copy programs: its Program Files folder and
// the running keylatch are directories of the test.
type progHost struct {
	*fakeWinHost
	self, dir, daemon string
	secured           []string
	images            map[string]string
}

func (h *progHost) Binary(string) (string, error) { return h.daemon, nil }
func (h *progHost) Executable() (string, error)   { return h.self, nil }
func (h *progHost) ProgramDir() (string, error)   { return h.dir, nil }
func (h *progHost) SecurePath(p string) error {
	h.secured = append(h.secured, p)
	return os.Chmod(p, 0o755)
}
func (h *progHost) SetServiceImage(name, exe string, _ []string) error {
	if h.images == nil {
		h.images = map[string]string{}
	}
	h.images[name] = exe
	return nil
}

func newProgHost(t *testing.T) *progHost {
	t.Helper()
	scoop := filepath.Join(t.TempDir(), "current")
	return &progHost{
		fakeWinHost: &fakeWinHost{elevated: true, store: &fakeStore{}},
		self:        writeSource(t, scoop, "keylatch.exe", "keylatch build 1"),
		daemon:      writeSource(t, scoop, "keylatchd.exe", "keylatchd build 1"),
		dir:         filepath.Join(t.TempDir(), "Program Files", "Keylatch"),
	}
}

func TestWindowsInstallCopiesTheProgramsAndTheServicesRunTheCopies(t *testing.T) {
	host := newProgHost(t)
	var out bytes.Buffer
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch"), Out: &out}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "keylatchd build 1", readFile(t, filepath.Join(host.dir, "keylatchd.exe")))
	assert.Equal(t, "keylatch build 1", readFile(t, filepath.Join(host.dir, "keylatch.exe")))
	assert.Contains(t, host.secured, host.dir, "the directory has its own DACL")
	// Each program gets its DACL as a new file, before it replaces the target.
	assert.Len(t, host.secured, 3)
	assert.Contains(t, host.secured[1], ".keylatchd.exe.new-")
	assert.Contains(t, host.secured[2], ".keylatch.exe.new-")
	require.Len(t, host.created, 3)
	for _, s := range host.created {
		assert.Equal(t, filepath.Join(host.dir, "keylatchd.exe"), s.Exe, s.Name)
	}
	assert.Equal(t, 1, strings.Count(out.String(), "copied "))
	assert.Contains(t, out.String(), host.dir)
}

func TestWindowsInstallPointsExistingServicesAtTheCopies(t *testing.T) {
	host := newProgHost(t)
	host.exists = true
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	want := filepath.Join(host.dir, "keylatchd.exe")
	assert.Equal(t, map[string]string{WindowsServiceName: want, WindowsPromptServiceName: want, WindowsSandboxServiceName: want}, host.images)
	assert.Empty(t, host.created)
}

func TestWindowsInstallCopiesNothingWhenTheRunningProgramIsTheSystemCopy(t *testing.T) {
	host := newProgHost(t)
	host.self = writeSource(t, host.dir, "keylatch.exe", "installed keylatch")
	host.daemon = writeSource(t, host.dir, "keylatchd.exe", "installed keylatchd")
	host.exists = true
	var out bytes.Buffer
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch"), Out: &out}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "installed keylatchd", readFile(t, host.daemon))
	assert.False(t, hasCopyMarker(host.dir))
	assert.Empty(t, host.images)
	assert.NotContains(t, out.String(), "copied ")
}

func TestWindowsInstallRefusesASourceThatIsNotARegularFile(t *testing.T) {
	host := newProgHost(t)
	host.self = filepath.Dir(host.self)
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.NoFileExists(t, filepath.Join(host.dir, "keylatchd.exe"))
	assert.Empty(t, host.created)
}

func TestWindowsInstallRefusesACopyThatDoesNotReadBack(t *testing.T) {
	host := newProgHost(t)
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	in.copyWrite = func(f *os.File, data []byte) error {
		_, err := f.Write(data[1:])
		return err
	}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.NoFileExists(t, filepath.Join(host.dir, "keylatchd.exe"))
	assert.Empty(t, host.created)
}

func TestWindowsUpgradeReplacesTheCopies(t *testing.T) {
	host := newProgHost(t)
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	writeSource(t, filepath.Dir(host.self), "keylatch.exe", "keylatch build 2")
	writeSource(t, filepath.Dir(host.self), "keylatchd.exe", "keylatchd build 2")
	_, err = in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "keylatchd build 2", readFile(t, filepath.Join(host.dir, "keylatchd.exe")))
	assert.Equal(t, "keylatch build 2", readFile(t, filepath.Join(host.dir, "keylatch.exe")))
}

// progSim is the purge's Windows host with a Program Files folder.
type progSim struct {
	*winSim
	dir string
}

func (h *progSim) Executable() (string, error)                    { return "", errScript }
func (h *progSim) ProgramDir() (string, error)                    { return h.dir, nil }
func (h *progSim) SecurePath(string) error                        { return nil }
func (h *progSim) SetServiceImage(string, string, []string) error { return nil }

func TestWindowsPurgeRemovesTheCopiesAndTheScanListsThem(t *testing.T) {
	fastUnload(t)
	in, _, _, dir := winHost(t)
	progs := filepath.Join(dir, "Program Files", "Keylatch")
	mkfile(t, progs, "keylatch.exe")
	mkfile(t, progs, "keylatchd.exe")
	require.NoError(t, writeCopyMarker(progs))
	in.Host = &progSim{winSim: in.Host.(*winSim), dir: progs}

	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	assert.Contains(t, left, Leftover{"program copy", progs})

	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Empty(t, res.Leftovers)
	assert.Equal(t, PurgeRemoved, statusOf(res, "program copy", progs))
	assert.NoDirExists(t, progs)
}

func TestWindowsPurgeLeavesProgramsAPackageInstalled(t *testing.T) {
	fastUnload(t)
	in, _, _, dir := winHost(t)
	progs := filepath.Join(dir, "Program Files", "Keylatch")
	mkfile(t, progs, "keylatch.exe")
	in.Host = &progSim{winSim: in.Host.(*winSim), dir: progs}
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeMissing, statusOf(res, "program copy", progs))
	assert.FileExists(t, filepath.Join(progs, "keylatch.exe"))
}
