package brokerd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// chmodOwn stands for the system's ownership, which an unprivileged test cannot
// set: it sets the mode on the open file and records the call.
func chmodOwn(owned *[]string) func(*os.File, os.FileMode) error {
	return func(f *os.File, mode os.FileMode) error {
		if owned != nil {
			*owned = append(*owned, f.Name())
		}
		return f.Chmod(mode)
	}
}

func chmodDir(p string) error { return os.Chmod(p, 0o755) }

func testCopier(owned *[]string) systemCopier {
	return systemCopier{ownFile: chmodOwn(owned), ownDir: chmodDir}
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
	require.NoError(t, testCopier(&owned).put(dest, img, 0o755))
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
	c := testCopier(nil)
	c.write = func(f *os.File, data []byte) error {
		_, err := f.Write(append([]byte("tampered "), data...))
		return err
	}
	err = c.put(dest, img, 0o755)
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
	c := testCopier(nil)
	c.write = func(*os.File, []byte) error { return errors.New("disk full") }
	require.Error(t, c.put(filepath.Join(dir, "keylatch"), img, 0o755))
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
	in.SystemOwnFile, in.SystemOwnDir = chmodOwn(nil), chmodDir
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
	names, marked := readCopyMarker(libexec, macCopyNames)
	assert.True(t, marked)
	assert.Equal(t, []string{"keylatchd", "keylatch", "bin/keylatch"}, names)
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
	_, marked := readCopyMarker(libexec, macCopyNames)
	assert.False(t, marked)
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
	require.NoError(t, testCopier(nil).writeCopyMarker(libexec, macCopyNames))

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
	securedDirs       []string
	images            map[string]string
	// running is the image path each existing service has.
	running map[string]string
	stopped []string
	// untrusted is a path prefix CheckTrusted refuses.
	untrusted string
	// refuseOnce lists paths CheckTrusted refuses the first time it is asked.
	refuseOnce map[string]bool
}

func (h *progHost) Binary(string) (string, error) { return h.daemon, nil }
func (h *progHost) Executable() (string, error)   { return h.self, nil }
func (h *progHost) ProgramDir() (string, error)   { return h.dir, nil }
func (h *progHost) SecureProgramFile(f *os.File) error {
	h.secured = append(h.secured, f.Name())
	return f.Chmod(0o755)
}
func (h *progHost) SecureProgramDir(p string) error {
	h.securedDirs = append(h.securedDirs, p)
	return os.Chmod(p, 0o755)
}
func (h *progHost) ServiceImage(name string) (string, error) { return h.running[name], nil }
func (h *progHost) SetServiceImage(name, exe string, _ []string) error {
	if h.images == nil {
		h.images = map[string]string{}
	}
	h.images[name] = exe
	h.running[name] = exe
	return nil
}
func (h *progHost) CheckTrusted(p string) error {
	if h.untrusted != "" && strings.HasPrefix(p, h.untrusted) {
		return errors.New("a user can change it")
	}
	if h.refuseOnce[p] {
		delete(h.refuseOnce, p)
		return errors.New("its owner is the administrator's own account")
	}
	return nil
}
func (h *progHost) StopService(name string) error { h.stopped = append(h.stopped, name); return nil }

func newProgHost(t *testing.T) *progHost {
	t.Helper()
	scoop := filepath.Join(t.TempDir(), "current")
	return &progHost{
		fakeWinHost: &fakeWinHost{elevated: true, store: &fakeStore{}},
		self:        writeSource(t, scoop, "keylatch.exe", "keylatch build 1"),
		daemon:      writeSource(t, scoop, "keylatchd.exe", "keylatchd build 1"),
		dir:         filepath.Join(t.TempDir(), "Program Files", "Keylatch"),
		running:     map[string]string{},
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
	assert.Contains(t, host.securedDirs, host.dir, "the directory has its own DACL")
	// Each program gets its DACL as a new file, before it replaces the target.
	assert.Len(t, host.secured, 3, "the marker and both programs")
	assert.Contains(t, host.secured[0], copyMarker)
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
	for _, n := range []string{WindowsServiceName, WindowsPromptServiceName, WindowsSandboxServiceName} {
		host.running[n] = `"` + host.daemon + `" broker --service`
	}
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	want := filepath.Join(host.dir, "keylatchd.exe")
	assert.Equal(t, map[string]string{WindowsServiceName: want, WindowsPromptServiceName: want, WindowsSandboxServiceName: want}, host.images)
	assert.Empty(t, host.created)
	assert.ElementsMatch(t, []string{WindowsServiceName, WindowsPromptServiceName, WindowsSandboxServiceName}, host.stopped, "the services that ran the old program are stopped")
}

func TestWindowsInstallCopiesNothingWhenTheRunningProgramIsTheSystemCopy(t *testing.T) {
	host := newProgHost(t)
	host.self = writeSource(t, host.dir, "keylatch.exe", "installed keylatch")
	host.daemon = writeSource(t, host.dir, "keylatchd.exe", "installed keylatchd")
	host.exists = true
	scoop := `C:\Users\a\scoop\apps\keylatch\current\keylatchd.exe`
	for _, n := range []string{WindowsServiceName, WindowsPromptServiceName, WindowsSandboxServiceName} {
		host.running[n] = scoop + " broker --service"
	}
	var out bytes.Buffer
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch"), Out: &out}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "installed keylatchd", readFile(t, host.daemon))
	assert.Len(t, host.images, 3, "services left on the Scoop path are pointed at the Program Files copy")
	for n, exe := range host.images {
		assert.Equal(t, host.daemon, exe, n)
	}
	assert.Contains(t, host.securedDirs, host.dir, "an existing directory gets its DACL again")
	_, marked := readCopyMarker(host.dir, windowsPrograms)
	assert.False(t, marked)
	assert.NotContains(t, out.String(), "copied ")
}

// An administrator unpacked the programs into the Program Files folder: they are
// there, but owned by that administrator's account, so they are copied over
// themselves with the protected owner and DACL.
func TestWindowsInstallSecuresProgramsUnpackedIntoProgramFiles(t *testing.T) {
	host := newProgHost(t)
	host.self = writeSource(t, host.dir, "keylatch.exe", "unpacked keylatch")
	host.daemon = writeSource(t, host.dir, "keylatchd.exe", "unpacked keylatchd")
	host.refuseOnce = map[string]bool{host.self: true}
	var out bytes.Buffer
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch"), Out: &out}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "unpacked keylatch", readFile(t, host.self))
	assert.Equal(t, "unpacked keylatchd", readFile(t, host.daemon))
	var secured []string
	for _, p := range host.secured {
		secured = append(secured, strings.SplitN(filepath.Base(p), ".new-", 2)[0])
	}
	assert.Subset(t, secured, []string{".keylatch.exe", ".keylatchd.exe"}, "both programs were written again through a secured handle")
	assert.Contains(t, out.String(), "copied ")
	for n, exe := range host.images {
		assert.Equal(t, host.daemon, exe, n)
	}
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
func (h *progSim) SecureProgramFile(*os.File) error               { return nil }
func (h *progSim) SecureProgramDir(string) error                  { return nil }
func (h *progSim) ServiceImage(string) (string, error)            { return "", nil }
func (h *progSim) SetServiceImage(string, string, []string) error { return nil }
func (h *progSim) StopService(string) error                       { return nil }
func (h *progSim) CheckTrusted(string) error                      { return nil }

func TestWindowsPurgeRemovesTheCopiesAndTheScanListsThem(t *testing.T) {
	fastUnload(t)
	in, _, _, dir := winHost(t)
	progs := filepath.Join(dir, "Program Files", "Keylatch")
	mkfile(t, progs, "keylatch.exe")
	mkfile(t, progs, "keylatchd.exe")
	require.NoError(t, testCopier(nil).writeCopyMarker(progs, windowsPrograms))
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

// ---- trust, ownership and race checks ----

func withVersion(t *testing.T, v string) {
	t.Helper()
	old := runningVersion
	runningVersion = func() string { return v }
	t.Cleanup(func() { runningVersion = old })
}

func TestCheckProgramVersionRunsTheCopyAndComparesTheVersion(t *testing.T) {
	withVersion(t, "1.2.3")
	run := &scriptRunner{out: map[string]string{"keylatchd --version": "keylatchd 1.2.3 (abc)\n"}, baseNames: true}
	require.NoError(t, checkProgramVersion(context.Background(), run, "/usr/local/libexec/keylatch/keylatchd"))
	assert.Equal(t, []string{"/usr/local/libexec/keylatch/keylatchd"}, run.programs, "it is run from the copy")

	run = &scriptRunner{out: map[string]string{"keylatchd --version": "keylatchd 1.2.4\n"}, baseNames: true}
	err := checkProgramVersion(context.Background(), run, "/x/keylatchd")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1.2.4")

	run = &scriptRunner{fail: map[string]error{"keylatchd --version": errScript}, baseNames: true}
	require.Error(t, checkProgramVersion(context.Background(), run, "/x/keylatchd"))
}

func TestMacInstallRefusesAKeylatchdOfAnotherVersionAndRunsOnlyTheCopy(t *testing.T) {
	withVersion(t, "1.2.3")
	in, _, _ := macCopyInstaller(t)
	run := in.Run.(*scriptRunner)
	run.out["keylatchd --version"] = "keylatchd 0.9.0\n"
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "0.9.0")
	assert.NoFileExists(t, filepath.Join(in.Root, macLibexec, "keylatchd"), "the refused copy is removed")
	for _, prog := range run.programs {
		assert.NotContains(t, prog, "bin"+string(filepath.Separator)+"keylatchd", "the source is never run")
	}
	assert.Contains(t, strings.Join(run.programs, "\n"), filepath.Join(in.Root, macLibexec, "keylatchd"))
}

func TestMacInstallAcceptsAKeylatchdOfTheSameVersion(t *testing.T) {
	withVersion(t, "1.2.3")
	in, _, _ := macCopyInstaller(t)
	in.Run.(*scriptRunner).out["keylatchd --version"] = "keylatchd 1.2.3\n"
	_, err := in.Install(context.Background())
	require.NoError(t, err)
}

func TestMacInstallRefusesADirectoryAUserCanChangeBeforeWritingAnything(t *testing.T) {
	for name, bad := range map[string]func(root string) string{
		"libexec itself":     func(root string) string { return filepath.Join(root, macLibexec) },
		"an ancestor of it":  func(root string) string { return filepath.Join(root, "usr", "local") },
		"the directory root": func(root string) string { return root },
	} {
		t.Run(name, func(t *testing.T) {
			in, _, out := macCopyInstaller(t)
			var checked []string
			in.Closed = func(p string) error {
				checked = append(checked, p)
				// A real check walks up from the path: this one fails when the
				// directory it was asked about is, or is below, the one a user owns.
				if rel, err := filepath.Rel(bad(in.Root), p); err == nil && !strings.HasPrefix(rel, "..") {
					return errors.New("owned by a user")
				}
				return nil
			}
			_, err := in.Install(context.Background())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "owned by a user")
			assert.NoDirExists(t, filepath.Join(in.Root, macLibexec))
			assert.NoFileExists(t, filepath.Join(in.Root, macBinDir, "keylatch"))
			assert.NotContains(t, out.String(), "copied ")
			assert.NotEmpty(t, checked)
		})
	}
}

func TestMacInstallSkipsTheBinCopyWhenThatDirectoryIsNotClosed(t *testing.T) {
	in, _, out := macCopyInstaller(t)
	in.Closed = func(p string) error {
		if strings.HasPrefix(p, filepath.Join(in.Root, macBinDir)) {
			return errors.New("owned by a user")
		}
		return nil
	}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(in.Root, macLibexec, "keylatch"))
	assert.NoFileExists(t, filepath.Join(in.Root, macBinDir, "keylatch"))
	assert.Contains(t, out.String(), "not /usr/local/bin")
	names, _ := readCopyMarker(filepath.Join(in.Root, macLibexec), macCopyNames)
	assert.Equal(t, []string{"keylatchd", "keylatch"}, names)
}

func TestMacInstallChecksBothCopiesAfterWritingThem(t *testing.T) {
	in, _, _ := macCopyInstaller(t)
	var checked []string
	in.Closed = func(p string) error { checked = append(checked, p); return nil }
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	libexec := filepath.Join(in.Root, macLibexec)
	assert.Contains(t, checked, filepath.Join(libexec, "keylatchd"))
	assert.Contains(t, checked, filepath.Join(libexec, "keylatch"))

	in, _, _ = macCopyInstaller(t)
	in.Closed = func(p string) error {
		if filepath.Base(p) == "keylatch" && filepath.Base(filepath.Dir(p)) == "keylatch" {
			return errors.New("not root's")
		}
		return nil
	}
	_, err = in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not root's")
}

func TestMacInstallDoesNotOverwriteWhatAPackageInstalled(t *testing.T) {
	in, _, _ := macCopyInstaller(t)
	libexec := filepath.Join(in.Root, macLibexec)
	writeSource(t, libexec, "keylatchd", "packaged keylatchd")
	writeSource(t, libexec, "keylatch", "packaged keylatch")
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "/usr/local/bin/keylatch setup broker")
	assert.Equal(t, "packaged keylatchd", readFile(t, filepath.Join(libexec, "keylatchd")))
	assert.Equal(t, "packaged keylatch", readFile(t, filepath.Join(libexec, "keylatch")))
}

func TestMarkerLinkIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	victim := writeSource(t, t.TempDir(), "victim", "do not touch")
	link := filepath.Join(dir, copyMarker)
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	require.NoError(t, testCopier(nil).writeCopyMarker(dir, []string{"keylatchd"}))
	assert.Equal(t, "do not touch", readFile(t, victim), "the file the link named is unchanged")
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "the link was replaced by the marker")
	names, ok := readCopyMarker(dir, []string{"keylatchd"})
	assert.True(t, ok)
	assert.Equal(t, []string{"keylatchd"}, names)
}

func TestReadProgramRefusesASourceSwappedForALinkAfterTheCheck(t *testing.T) {
	dir := t.TempDir()
	src := writeSource(t, dir, "keylatch", "checked bytes")
	other := writeSource(t, dir, "other", "other bytes")
	old := afterProgramCheck
	t.Cleanup(func() { afterProgramCheck = old })
	swapped := true
	afterProgramCheck = func(p string) {
		require.NoError(t, os.Remove(p))
		if err := os.Symlink(other, p); err != nil {
			swapped = false
		}
	}
	_, err := readProgram(src)
	if !swapped {
		t.Skip("no symbolic links here")
	}
	require.Error(t, err)
}

func TestPurgeRemovesOnlyWhatTheMarkerListsAndTheStrayFilesOfThoseNames(t *testing.T) {
	in, _, root := macHost(t)
	libexec := filepath.Join(root, macLibexec)
	mkfile(t, root, macLibexec+"/keylatchd")
	mkfile(t, root, macLibexec+"/keylatch")
	mkfile(t, root, macLibexec+"/other-tool")
	mkfile(t, root, macLibexec+"/.keylatchd.new-0123")
	mkfile(t, root, macLibexec+"/.keylatch.old-0123")
	mkfile(t, root, macLibexec+"/.unrelated.new-0123")
	mkfile(t, root, macBinDir+"/keylatch")
	// The marker lists the libexec programs and not the one in /usr/local/bin, and
	// a name that is no program of ours.
	body := "# note\nkeylatchd\nkeylatch\n../../../etc/passwd\n"
	require.NoError(t, os.WriteFile(filepath.Join(libexec, copyMarker), []byte(body), 0o644))

	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeRemoved, statusOf(res, "program copy", "/"+macLibexec))
	for _, gone := range []string{"keylatchd", "keylatch", ".keylatchd.new-0123", ".keylatch.old-0123", copyMarker} {
		assert.NoFileExists(t, filepath.Join(libexec, gone), gone)
	}
	assert.FileExists(t, filepath.Join(libexec, "other-tool"))
	assert.FileExists(t, filepath.Join(libexec, ".unrelated.new-0123"))
	assert.FileExists(t, filepath.Join(root, macBinDir, "keylatch"), "setup did not copy it")
}

func TestWindowsInstallRefusesAKeylatchdOfAnotherVersion(t *testing.T) {
	withVersion(t, "1.2.3")
	host := newProgHost(t)
	run := &scriptRunner{out: map[string]string{"keylatchd.exe --version": "keylatchd 0.9.0\n"}, baseNames: true}
	in := &WindowsInstaller{Host: host, Run: run, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.NoFileExists(t, filepath.Join(host.dir, "keylatchd.exe"))
	assert.Empty(t, host.created)
	assert.Equal(t, []string{filepath.Join(host.dir, "keylatchd.exe")}, run.programs, "only the copy is run")
}

func TestCommandProgramReadsQuotedAndPlainImagePaths(t *testing.T) {
	assert.Equal(t, `C:\Program Files\Keylatch\keylatchd.exe`, commandProgram(`"C:\Program Files\Keylatch\keylatchd.exe" broker --service`))
	assert.Equal(t, `C:\k\keylatchd.exe`, commandProgram(`C:\k\keylatchd.exe broker`))
	assert.Empty(t, commandProgram(""))
}

// ---- links inside the broker's state ----

func TestMacInstallDoesNotFollowALinkInTheStateDirectory(t *testing.T) {
	for name, plant := range map[string]func(t *testing.T, state, outside string){
		"state directory": func(t *testing.T, state, outside string) {
			require.NoError(t, os.MkdirAll(filepath.Dir(state), 0o755))
			require.NoError(t, os.Symlink(outside, state))
		},
		"keys directory": func(t *testing.T, state, outside string) {
			require.NoError(t, os.MkdirAll(state, 0o755))
			require.NoError(t, os.Symlink(outside, filepath.Join(state, "keys")))
		},
		"root file, dangling": func(t *testing.T, state, outside string) {
			require.NoError(t, os.MkdirAll(filepath.Join(state, "keys"), 0o700))
			require.NoError(t, os.Symlink(filepath.Join(outside, "planted"), filepath.Join(state, "keys", "root.key")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			run := &scriptRunner{
				fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
				out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
			}
			in := macInstaller(t, run, &fakeStore{})
			var owned []string
			in.Own = func(p string) error { owned = append(owned, p); return nil }
			outside := t.TempDir()
			require.NoError(t, os.Chmod(outside, 0o755))
			plant(t, filepath.Join(in.Root, macStateDir), outside)
			if _, err := os.Lstat(filepath.Join(in.Root, macStateDir)); err != nil && name != "state directory" {
				t.Skip("no symbolic links here")
			}
			_, err := in.Install(context.Background())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "symbolic link")
			assert.Empty(t, owned, "nothing was given away")
			entries, _ := os.ReadDir(outside)
			assert.Empty(t, entries, "nothing was created where the link points")
			// Windows has no unix modes to compare: a directory there always reads
			// as 0777.
			if runtime.GOOS != "windows" {
				info, _ := os.Stat(outside)
				assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
			}
			assert.False(t, run.called("dscl . -create /Users/_keylatch"), "the install stopped before it changed the system")
		})
	}
}

func TestNoFollowHelpersRefuseALink(t *testing.T) {
	dir := t.TempDir()
	target := writeSource(t, dir, "target", "x")
	require.NoError(t, os.Chmod(target, 0o644))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	require.Error(t, chmodChecked(link, 0o400, false, nil))
	info, _ := os.Stat(target)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	require.Error(t, createNoFollow(link, []byte("y"), 0o400))
	dangling := filepath.Join(dir, "dangling")
	require.NoError(t, os.Symlink(filepath.Join(dir, "nowhere"), dangling))
	require.Error(t, createNoFollow(dangling, []byte("z"), 0o400))
	assert.NoFileExists(t, filepath.Join(dir, "nowhere"))
}

func TestMacInstallRemovesALinkAtTheOldRunDirectoryWithoutEnteringIt(t *testing.T) {
	in, _, _ := macCopyInstaller(t)
	outside := t.TempDir()
	mkfile(t, outside, "broker.log")
	state := filepath.Join(in.Root, macStateDir)
	require.NoError(t, os.MkdirAll(state, 0o755))
	if err := os.Symlink(outside, filepath.Join(state, "run")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	require.NoError(t, in.leaveOldRunDir(state))
	assert.NoFileExists(t, filepath.Join(state, "run"))
	assert.FileExists(t, filepath.Join(outside, "broker.log"), "what the link named is untouched")
	assert.NoFileExists(t, filepath.Join(state, "broker.log"))
}

func TestWindowsInstallRefusesServicesThatWouldRunAProgramAUserCanChange(t *testing.T) {
	host := newProgHost(t)
	// The check refuses the Program Files copy itself, as when a folder above it
	// let users write: nothing is created or changed.
	host.untrusted = host.dir
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "which a user could change")
	assert.Empty(t, host.created)
	assert.Empty(t, host.images)
	assert.Zero(t, host.started)
}

func TestInstallFromTheDesktopAppsCopyEndsWithServicesOnTheProtectedCopy(t *testing.T) {
	host := newProgHost(t)
	app := filepath.Join(t.TempDir(), "AppData", "Local", "Keylatch")
	host.self = writeSource(t, app, "keylatch.exe", "desktop keylatch")
	host.daemon = writeSource(t, app, "keylatchd.exe", "desktop keylatchd")
	host.exists = true
	for _, n := range []string{WindowsServiceName, WindowsPromptServiceName, WindowsSandboxServiceName} {
		host.running[n] = host.daemon
	}
	host.untrusted = app
	in := &WindowsInstaller{Host: host, Run: &scriptRunner{}, StateRoot: filepath.Join(t.TempDir(), "keylatch")}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	want := filepath.Join(host.dir, "keylatchd.exe")
	assert.Equal(t, map[string]string{WindowsServiceName: want, WindowsPromptServiceName: want, WindowsSandboxServiceName: want}, host.images)
	assert.Equal(t, "desktop keylatchd", readFile(t, want))
}

func TestCheckServiceImageStopsAServiceStartedFromAProgramAUserCanChange(t *testing.T) {
	const user = `C:\Users\a\AppData\Local\Keylatch\keylatchd.exe`
	exe := func() (string, error) { return user, nil }
	var asked string
	err := checkServiceImage("keylatch-prompt", exe, func(p string) (string, bool) { asked = p; return "", false })
	require.Error(t, err)
	assert.Equal(t, user, asked)
	assert.Contains(t, err.Error(), "keylatch-prompt")
	assert.Contains(t, err.Error(), "keylatch setup broker")

	require.NoError(t, checkServiceImage("keylatch", exe, func(p string) (string, bool) { return p, true }))
	require.Error(t, checkServiceImage("keylatch", func() (string, error) { return "", errors.New("no") }, func(p string) (string, bool) { return p, true }))
}

func TestCheckHelperImageRefusesToStartAHelperWhoseProgramAUserCanChange(t *testing.T) {
	var asked string
	trusted := func(ok bool) func(string) (string, bool) {
		return func(p string) (string, bool) { asked = p; return p, ok }
	}
	const image = `"C:\Users\a\AppData\Local\Keylatch\keylatchd.exe" keylatch-prompt-service`
	err := checkHelperImage("keylatch-prompt", image, trusted(false))
	require.Error(t, err)
	assert.Equal(t, `C:\Users\a\AppData\Local\Keylatch\keylatchd.exe`, asked, "the program is the first word of the image path")
	assert.Contains(t, err.Error(), "did not start it")

	require.NoError(t, checkHelperImage("keylatch-sandbox", `C:\Program Files\Keylatch\keylatchd.exe keylatch-sandbox-service`, trusted(true)))
	require.Error(t, checkHelperImage("keylatch-sandbox", "", trusted(true)))
}

func TestHelperServiceAccessLetsTheBrokerReadItsConfiguration(t *testing.T) {
	assert.Contains(t, HelperServiceSDDL("S-1-5-80-1"), "(A;;CCLCRPWP;;;S-1-5-80-1)")
}

func TestMacInstallRefusesAHardLinkToTheRootFile(t *testing.T) {
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
		out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
	}
	in := macInstaller(t, run, &fakeStore{})
	var owned []string
	in.Own = func(p string) error { owned = append(owned, p); return nil }
	keysDir := filepath.Join(in.Root, macStateDir, "keys")
	require.NoError(t, os.MkdirAll(keysDir, 0o700))
	secret := writeSource(t, t.TempDir(), "root-owned-file", "secret")
	require.NoError(t, os.Chmod(secret, 0o644))
	if err := os.Link(secret, filepath.Join(keysDir, "root.key")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hard link")
	info, _ := os.Stat(secret)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "the file the name was linked to is unchanged")
	assert.NotContains(t, owned, filepath.Join(keysDir, "root.key"))
}

// ---- the broker's log ----

func macLogInstaller(t *testing.T) *MacInstaller {
	t.Helper()
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
		out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
	}
	in := macInstaller(t, run, &fakeStore{})
	in.SystemOwnFile, in.SystemOwnDir = chmodOwn(nil), chmodDir
	return in
}

// recordLogOwner stands for giving the log to the broker's account, which an
// unprivileged test cannot do: it records the file it was given.
func recordLogOwner(owned *[]string) func(*os.File) error {
	return func(f *os.File) error {
		*owned = append(*owned, f.Name())
		return nil
	}
}

func TestMacInstallMakesTheBrokerLogInVarLogAndRemovesTheOldOne(t *testing.T) {
	in := macLogInstaller(t)
	var owned []string
	in.ownLog = recordLogOwner(&owned)
	state := filepath.Join(in.Root, macStateDir)
	require.NoError(t, os.MkdirAll(filepath.Join(state, "run"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(state, "run", "broker.log"), []byte("old run log"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(state, "broker.log"), []byte("old state log"), 0o644))
	_, err := in.Install(context.Background())
	require.NoError(t, err)

	log := filepath.Join(in.Root, macBrokerLog)
	info, err := os.Lstat(log)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.Equal(t, []string{log}, owned, "given to the broker's account through its descriptor")
	assert.Empty(t, readFile(t, log), "nothing was moved into it")
	assert.NoFileExists(t, filepath.Join(state, "broker.log"), "the property list names the log in /var/log, so the old one goes")
	assert.NoDirExists(t, filepath.Join(state, "run"))
}

func TestMacInstallRefusesADirectoryAtTheOldLog(t *testing.T) {
	in := macLogInstaller(t)
	state := filepath.Join(in.Root, macStateDir)
	require.NoError(t, os.MkdirAll(filepath.Join(state, "broker.log"), 0o755))
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory")
}

func TestMacInstallReplacesALogAnotherAccountOwnsWithoutChowningIt(t *testing.T) {
	in := macLogInstaller(t)
	log := filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	require.NoError(t, os.WriteFile(log, []byte("planted"), 0o666))
	// Holding the planted file open keeps its inode allocated, so the file made in
	// its place cannot be given the same inode number once the name is unlinked.
	planted, err := os.Open(log) //nolint:gosec // G304: a path under the test's root
	require.NoError(t, err)
	t.Cleanup(func() { _ = planted.Close() })
	before, err := planted.Stat()
	require.NoError(t, err)
	in.logOwners = func(uint32) bool { return false } // the file belongs to someone else
	var owned []string
	in.ownLog = recordLogOwner(&owned)
	_, err = in.Install(context.Background())
	require.NoError(t, err)
	after, err := os.Stat(log)
	require.NoError(t, err)
	assert.False(t, os.SameFile(before, after), "a new file took the name")
	held, err := io.ReadAll(planted)
	require.NoError(t, err)
	assert.Equal(t, "planted", string(held), "the planted file was unlinked, not written")
	still, err := planted.Stat()
	require.NoError(t, err)
	assert.Equal(t, before.Mode().Perm(), still.Mode().Perm(), "the planted file's mode was not changed")
	assert.Empty(t, readFile(t, log))
	assert.Equal(t, os.FileMode(0o600), after.Mode().Perm())
	assert.Equal(t, []string{log}, owned, "only the new file was given to the broker's account")
}

func TestMacInstallKeepsAnExistingBrokerLogAndRefusesALinkAtItsName(t *testing.T) {
	in := macLogInstaller(t)
	log := filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	require.NoError(t, os.WriteFile(log, []byte("earlier output"), 0o600))
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "earlier output", readFile(t, log))
	info, _ := os.Stat(log)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	in = macLogInstaller(t)
	log = filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	target := writeSource(t, t.TempDir(), "victim", "do not touch")
	if err := os.Symlink(target, log); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	_, err = in.Install(context.Background())
	require.Error(t, err)
	assert.Equal(t, "do not touch", readFile(t, target))

	in = macLogInstaller(t)
	log = filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	require.NoError(t, os.Link(writeSource(t, t.TempDir(), "other", "x"), log))
	_, err = in.Install(context.Background())
	require.Error(t, err, "a log with a second name is refused")
}

func TestMacPurgeAndTheScanKnowTheBrokerLog(t *testing.T) {
	in, _, root := macHost(t)
	mkfile(t, root, macBrokerLog)
	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	assert.Contains(t, left, Leftover{"log", "/" + macBrokerLog})
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeRemoved, statusOf(res, "log", "/"+macBrokerLog))
	assert.NoFileExists(t, filepath.Join(root, macBrokerLog))
	assert.Empty(t, res.Leftovers)
	var removed []string
	for _, s := range MacUninstallSteps() {
		if len(s.Argv) > 1 && s.Argv[0] == macRm {
			removed = s.Argv
		}
	}
	assert.Contains(t, removed, "/"+macBrokerLog, "uninstall removes it too")
}

func TestMacInstallStopsTheRunningBrokerBeforeItTouchesTheState(t *testing.T) {
	fastUnload(t)
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript},
		out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
	}
	in := macInstaller(t, run, &fakeStore{})
	// launchd reports the job loaded until it is booted out.
	loaded := true
	in.Run = &hookRunner{inner: run, before: func(line string) error {
		switch {
		case strings.HasPrefix(line, "launchctl bootout system/dev.keylatch.broker"):
			loaded = false
		case line == "launchctl print system/dev.keylatch.broker" && !loaded:
			return fmt.Errorf("%w: %w", errScript, errLaunchdNotLoaded)
		}
		return nil
	}}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	boot, state := indexOf(run.calls, "launchctl bootout system/dev.keylatch.broker"), indexOf(run.calls, "dscl . -create /Users/_keylatch")
	require.GreaterOrEqual(t, boot, 0, "the broker was stopped: %v", run.calls)
	assert.Less(t, boot, state, "before the install changed anything")
	assert.GreaterOrEqual(t, indexOf(run.calls, "launchctl bootstrap system "+filepath.Join(in.Root, macDaemonPlist)), 0, "and loaded again at the end")
}

// hookRunner lets a test decide what a command does.
type hookRunner struct {
	inner  Runner
	before func(line string) error
}

func (h *hookRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if err := h.before(filepath.Base(name) + " " + strings.Join(args, " ")); err != nil {
		return nil, err
	}
	return h.inner.Run(ctx, stdin, name, args...)
}

func TestMacInstallRemovesALinkAtTheOldLogWithoutFollowingIt(t *testing.T) {
	in := macLogInstaller(t)
	state := filepath.Join(in.Root, macStateDir)
	require.NoError(t, os.MkdirAll(state, 0o755))
	victim := writeSource(t, t.TempDir(), "victim", "do not touch")
	if err := os.Symlink(victim, filepath.Join(state, "broker.log")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "do not touch", readFile(t, victim))
	_, err = os.Lstat(filepath.Join(state, "broker.log"))
	assert.True(t, os.IsNotExist(err))
}

func TestMacInstallRefusesProgramsRootDoesNotOwnWhateverPutThemThere(t *testing.T) {
	notRoots := func(name string) func(string) error {
		return func(p string) error {
			if filepath.Base(p) == name {
				return errors.New("not owned by root")
			}
			return nil
		}
	}
	for _, name := range []string{"keylatchd", "keylatch"} {
		// Installed by a package: the files are there, nothing is copied.
		in := macLogInstaller(t)
		libexec := filepath.Join(in.Root, macLibexec)
		writeSource(t, libexec, "keylatch", "packaged keylatch")
		writeSource(t, libexec, "keylatchd", "packaged keylatchd")
		in.Self = nil
		in.Closed = notRoots(name)
		_, err := in.Install(context.Background())
		require.Error(t, err, "a package-owned "+name)
		assert.Contains(t, err.Error(), "not owned by root")
		assert.False(t, in.Run.(*scriptRunner).called("dscl . -create"), "nothing was changed")

		// Already the system copy.
		in = macLogInstaller(t)
		libexec = filepath.Join(in.Root, macLibexec)
		self := writeSource(t, libexec, "keylatch", "system keylatch")
		writeSource(t, libexec, "keylatchd", "system keylatchd")
		in.Self = func() (string, error) { return self, nil }
		in.Closed = notRoots(name)
		_, err = in.Install(context.Background())
		require.Error(t, err, "the system copy of "+name)
	}

	// Copied now: the copies are checked after they are written.
	in, _, _ := macCopyInstaller(t)
	in.Closed = notRoots("keylatchd")
	_, err := in.Install(context.Background())
	require.Error(t, err)
}

// failedInstall runs an install of an installed broker whose presence right cannot be
// defined, which is after the broker was stopped.
func failedInstall(t *testing.T, bootstrapFails bool) (*scriptRunner, error) {
	t.Helper()
	fastUnload(t)
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript},
		out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
	}
	in := macInstaller(t, run, &fakeStore{})
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	run.calls = nil
	run.fail["security authorizationdb write"] = errors.New("authorization database is locked")
	if bootstrapFails {
		run.fail["launchctl bootstrap system "+filepath.Join(in.Root, macDaemonPlist)] = errors.New("bootstrap failed")
	}
	_, err = in.Install(context.Background())
	return run, err
}

func TestAFailedInstallStartsTheBrokerItStoppedAgain(t *testing.T) {
	run, err := failedInstall(t, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "running again")
	assert.Contains(t, err.Error(), "authorization database is locked", "the cause is kept")
	assert.Contains(t, err.Error(), "defining the presence right", "and the step")
	assert.True(t, indexOf(run.calls, "launchctl bootout system/dev.keylatch.broker") >= 0)
	assert.True(t, run.count("launchctl bootstrap system ") >= 1, "the job was loaded again: %v", run.calls)
}

func TestAFailedInstallSaysPlainlyThatTheBrokerIsStoppedWhenItCannotBeLoadedAgain(t *testing.T) {
	_, err := failedInstall(t, true)
	require.Error(t, err)
	for _, want := range []string{"the broker is stopped", "defining the presence right", "authorization database is locked", "bootstrap failed", "keylatch setup broker"} {
		assert.Contains(t, err.Error(), want)
	}
}

func TestInstallFailsOnALaunchctlErrorThatIsNotJobNotLoaded(t *testing.T) {
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errors.New("launchctl: Operation not permitted")},
		out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
	}
	in := macInstaller(t, run, &fakeStore{})
	run.fail["launchctl print"] = errors.New("Operation not permitted")
	// The scripted print error is turned into "not loaded" by the fake; use a runner
	// that reports a real failure instead.
	in.Run = &hookRunner{inner: run, before: func(line string) error {
		if strings.HasPrefix(line, "launchctl print") {
			return errors.New("Operation not permitted")
		}
		return nil
	}}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Operation not permitted")
	assert.False(t, run.called("dscl . -create"), "nothing was changed")
}
