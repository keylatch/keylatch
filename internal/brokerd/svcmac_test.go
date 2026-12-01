//go:build unix

package brokerd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
)

// macSim is a macOS host as the service account tools see it: a directory of
// accounts and groups, a LaunchDaemons directory under a temporary root, and
// the jobs launchd has loaded. Every command is recorded.
type macSim struct {
	mu     sync.Mutex
	root   string
	users  map[string]int
	groups map[string]int
	loaded map[string]bool
	cmds   []string
	// failOn makes a command whose line contains it fail.
	failOn string
	// racer runs when an account is given its id: another creation that took
	// the same one.
	racer func(id int)
}

func newMacSim(t *testing.T) *macSim {
	t.Helper()
	s := &macSim{root: t.TempDir(), users: map[string]int{"_keylatch": 300}, groups: map[string]int{"_keylatch": 300}, loaded: map[string]bool{}}
	if err := os.MkdirAll(filepath.Join(s.root, macLaunchDaemonsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *macSim) services() MacServices { return MacServices{Run: s, Root: s.root} }

func (s *macSim) ran(substr string) bool {
	for _, c := range s.cmds {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func (s *macSim) Run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	s.cmds = append(s.cmds, line)
	if s.failOn != "" && strings.Contains(line, s.failOn) {
		return nil, errors.New("failed")
	}
	switch name {
	case macDscl:
		return s.dscl(args)
	case macTee:
		return nil, os.WriteFile(args[0], stdin, 0o644)
	case macRm:
		// rm -f: a file that is not there is not an error.
		if err := os.Remove(args[1]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, nil
	case macLaunchctl:
		label := strings.TrimPrefix(args[len(args)-1], "system/")
		switch args[0] {
		case "bootstrap":
			label = strings.TrimSuffix(filepath.Base(args[len(args)-1]), ".plist")
			s.loaded[label] = true
		case "bootout":
			if !s.loaded[label] {
				return nil, errors.New("not loaded")
			}
			delete(s.loaded, label)
		}
	}
	return nil, nil
}

// dscl answers the few directory queries the tools make.
func (s *macSim) dscl(args []string) ([]byte, error) {
	table := func(path string) map[string]int {
		if strings.HasPrefix(path, "/Groups") {
			return s.groups
		}
		return s.users
	}
	switch args[1] {
	case "-read":
		t := table(args[2])
		id, ok := t[filepath.Base(args[2])]
		if !ok || id < 0 {
			return nil, errors.New("no such key")
		}
		return []byte(fmt.Sprintf("%s: %d\n", args[3], id)), nil
	case "-list":
		t := table(args[2])
		var b strings.Builder
		for n, id := range t {
			if id >= 0 {
				fmt.Fprintf(&b, "%s %d\n", n, id)
			}
		}
		if len(args) == 3 {
			b.Reset()
			for n := range t {
				fmt.Fprintln(&b, n)
			}
		}
		return []byte(b.String()), nil
	case "-create":
		t := table(args[2])
		name := filepath.Base(args[2])
		if len(args) == 3 {
			t[name] = -1
			return nil, nil
		}
		if args[3] == "UniqueID" || args[3] == "PrimaryGroupID" && strings.HasPrefix(args[2], "/Groups") {
			id, err := strconv.Atoi(args[4])
			if err != nil {
				return nil, err
			}
			t[name] = id
			if s.racer != nil && strings.HasPrefix(args[2], "/Users") {
				s.racer(id)
			}
		}
	case "-delete":
		delete(table(args[2]), filepath.Base(args[2]))
	}
	return nil, nil
}

func TestMacServiceName(t *testing.T) {
	for unit, want := range map[string]string{"worker.service": "worker", "a.service": "a", "db_sync2.service": "db_sync2"} {
		if got, err := MacServiceName(unit); err != nil || got != want {
			t.Errorf("MacServiceName(%q) = %q, %v", unit, got, err)
		}
	}
	for _, unit := range []string{"", ".service", "worker", "worker.timer", "Worker.service", "1x.service", "a-b.service", "a/b.service", "../x.service", strings.Repeat("a", 24) + ".service"} {
		if got, err := MacServiceName(unit); err == nil {
			t.Errorf("MacServiceName(%q) = %q, want a refusal", unit, got)
		}
	}
	if got := MacServiceAccount(strings.Repeat("a", 23)); len(got) != 31 {
		t.Errorf("the longest account name has %d characters, macOS allows 31", len(got))
	}
}

func TestMacServicePlistRoundTrips(t *testing.T) {
	program := []string{"/usr/local/libexec/worker", "--name", `a "b" <c> & d`}
	body := macServicePlist("worker", program)
	for _, want := range []string{"<string>_kl_svc_worker</string>", "<string>dev.keylatch.svc.worker</string>", "<key>UserName</key>", "&amp;", "&lt;c&gt;"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the property list lacks %q:\n%s", want, body)
		}
	}
	got, err := macPlistProgram(body)
	if err != nil || strings.Join(got, "\x00") != strings.Join(program, "\x00") {
		t.Fatalf("program = %q, %v", got, err)
	}
	if string(macServicePlist("worker", got)) != string(body) {
		t.Fatal("rendering what was read does not give the same property list")
	}
	for name, bad := range map[string]string{
		"no program":  `<plist><dict><key>Label</key><string>x</string></dict></plist>`,
		"empty":       `<plist><dict><key>ProgramArguments</key><array></array></dict></plist>`,
		"not strings": `<plist><dict><key>ProgramArguments</key><array><integer>1</integer></array></dict></plist>`,
		"not xml":     `<plist><dict>`,
	} {
		if _, err := macPlistProgram([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMacServicesCreateLoadRemove(t *testing.T) {
	sim := newMacSim(t)
	svc := sim.services()
	ctx := context.Background()
	program := []string{"/usr/local/libexec/worker", "--serve"}
	if err := svc.Create(ctx, "worker", program, false); err != nil {
		t.Fatal(err)
	}
	// The account is hidden, in the service range, and does not collide with _keylatch.
	if id := sim.users["_kl_svc_worker"]; id != 301 {
		t.Fatalf("account id = %d", id)
	}
	if sim.groups["_kl_svc_worker"] != 301 {
		t.Fatalf("group id = %d", sim.groups["_kl_svc_worker"])
	}
	for _, want := range []string{"UserShell /usr/bin/false", "IsHidden 1", "Password *", "NFSHomeDirectory /var/empty"} {
		if !sim.ran(want) {
			t.Errorf("no command set %q:\n%s", want, strings.Join(sim.cmds, "\n"))
		}
	}
	body, err := svc.ReadPlist("worker")
	if err != nil || string(body) != string(macServicePlist("worker", program)) {
		t.Fatalf("property list = %q, %v", body, err)
	}
	if !sim.ran("/usr/sbin/chown root:wheel") || !sim.ran("/bin/chmod 644") {
		t.Fatalf("the property list was not given to root:\n%s", strings.Join(sim.cmds, "\n"))
	}
	if sim.loaded["dev.keylatch.svc.worker"] {
		t.Fatal("Create loaded the job: it would run before it is enrolled")
	}
	if err := svc.Load(ctx, "worker"); err != nil || !sim.loaded["dev.keylatch.svc.worker"] {
		t.Fatalf("load: %v, loaded %v", err, sim.loaded)
	}

	if err := svc.Create(ctx, "worker", program, false); !errors.Is(err, ErrMacServiceExists) {
		t.Fatalf("creating a service twice = %v", err)
	}
	// Replacing keeps the account, stops the job and writes the new list.
	if err := svc.Create(ctx, "worker", []string{"/usr/local/libexec/other"}, true); err != nil {
		t.Fatal(err)
	}
	if sim.users["_kl_svc_worker"] != 301 || sim.loaded["dev.keylatch.svc.worker"] {
		t.Fatalf("after replacing: id %d, loaded %v", sim.users["_kl_svc_worker"], sim.loaded)
	}
	if body, _ := svc.ReadPlist("worker"); !strings.Contains(string(body), "/usr/local/libexec/other") {
		t.Fatalf("the property list was not replaced: %s", body)
	}

	if err := svc.Create(ctx, "second", program, false); err != nil || sim.users["_kl_svc_second"] != 302 {
		t.Fatalf("second service: %v, id %d", err, sim.users["_kl_svc_second"])
	}
	if err := svc.Load(ctx, "worker"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Remove(ctx, "worker"); err != nil {
		t.Fatal(err)
	}
	if _, ok := sim.users["_kl_svc_worker"]; ok || sim.loaded["dev.keylatch.svc.worker"] {
		t.Fatalf("worker remains: %v %v", sim.users, sim.loaded)
	}
	if _, ok := sim.groups["_kl_svc_worker"]; ok {
		t.Fatal("the group remains")
	}
	if _, err := svc.ReadPlist("worker"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the property list remains: %v", err)
	}
	if sim.users["_kl_svc_second"] != 302 || sim.users["_keylatch"] != 300 {
		t.Fatalf("another account was touched: %v", sim.users)
	}
	// Removing what is not there is not an error.
	if err := svc.Remove(ctx, "worker"); err != nil {
		t.Fatalf("removing a missing service = %v", err)
	}
}

func TestMacServicesCreateUndoesAFailure(t *testing.T) {
	for _, failOn := range []string{"UserShell", macTee, macChmod} {
		sim := newMacSim(t)
		sim.failOn = failOn
		err := sim.services().Create(context.Background(), "worker", []string{"/usr/local/libexec/worker"}, false)
		if err == nil {
			t.Fatalf("%s: no error", failOn)
		}
		if _, ok := sim.users["_kl_svc_worker"]; ok {
			t.Errorf("%s: the account remains: %v", failOn, sim.users)
		}
		if _, ok := sim.groups["_kl_svc_worker"]; ok {
			t.Errorf("%s: the group remains: %v", failOn, sim.groups)
		}
		if _, err := os.Lstat(macServicePlistPath(sim.root, "worker")); err == nil {
			t.Errorf("%s: the property list remains", failOn)
		}
	}
}

func TestMacServicesRefuseWhatTheyCannotRun(t *testing.T) {
	svc := newMacSim(t).services()
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		program []string
	}{
		{"Worker", []string{"/bin/true"}},
		{"worker", nil},
		{"worker", []string{"worker"}},
	} {
		if err := svc.Create(ctx, tc.name, tc.program, false); err == nil {
			t.Errorf("Create(%q, %q) succeeded", tc.name, tc.program)
		}
	}
}

func TestMacServicesRemoveReportsWhatItCouldNotDo(t *testing.T) {
	sim := newMacSim(t)
	svc := sim.services()
	if err := svc.Create(context.Background(), "worker", []string{"/bin/true"}, false); err != nil {
		t.Fatal(err)
	}
	sim.failOn = "-delete /Users/_kl_svc_worker"
	if err := svc.Remove(context.Background(), "worker"); err == nil || !strings.Contains(err.Error(), "_kl_svc_worker") {
		t.Fatalf("remove = %v", err)
	}
	// The rest was still done.
	if _, err := svc.ReadPlist("worker"); err == nil {
		t.Fatal("the property list stayed because the account could not be deleted")
	}
}

// fakeMacFiles is a file system of regular files and directories with chosen
// owners.
type fakeMacFiles struct {
	stat map[string]macStat
	data map[string][]byte
	link map[string]string
}

func (f *fakeMacFiles) Stat(p string) (macStat, error) {
	st, ok := f.stat[p]
	if !ok {
		return macStat{}, fs.ErrNotExist
	}
	return st, nil
}

func (f *fakeMacFiles) Resolve(p string) (string, error) {
	if l, ok := f.link[p]; ok {
		return l, nil
	}
	if _, ok := f.stat[p]; ok {
		return p, nil
	}
	return "", fs.ErrNotExist
}

func (f *fakeMacFiles) Head(p string, n int) ([]byte, error) {
	b, ok := f.data[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return b[:min(n, len(b))], nil
}

func (f *fakeMacFiles) Read(p string, _ int) ([]byte, error) {
	b, ok := f.data[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return b, nil
}

func (f *fakeMacFiles) Hash(p string) (string, error) {
	b, ok := f.data[p]
	if !ok {
		return "", fs.ErrNotExist
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (f *fakeMacFiles) file(p string, mode fs.FileMode, content string) {
	f.stat[p] = macStat{Mode: mode}
	f.data[p] = []byte(content)
}

func (f *fakeMacFiles) dir(p string, mode fs.FileMode) { f.stat[p] = macStat{Mode: fs.ModeDir | mode} }

func (f *fakeMacFiles) setProgram(program ...string) {
	f.data[macServicePlistPath("/", "worker")] = macServicePlist("worker", program)
}

const macCDHash = `cdhash H"3a1f5c0b9d"`

// macWorld is a Mac with one enrolled-looking service: a signed program in a
// directory only root can change, and its account and property list.
type macWorld struct {
	files *fakeMacFiles
	// uid is the uid of the account _kl_svc_worker.
	uid int
	// others is more of the account listing: "name id" lines.
	others string
	// sign is codesign's answer for a path; an error text means codesign failed.
	sign func(path string) (string, string)
	runs []string
	in   *macInspector
}

func newMacWorld() *macWorld {
	w := &macWorld{uid: 301, files: &fakeMacFiles{stat: map[string]macStat{}, data: map[string][]byte{}, link: map[string]string{}}}
	for _, d := range []string{"/", "/Library", "/Library/LaunchDaemons", "/usr", "/usr/local", "/usr/local/libexec", "/bin", "/opt", "/opt/jobs"} {
		w.files.dir(d, 0o755)
	}
	w.files.file("/usr/local/libexec/worker", 0o755, "\xcf\xfa\xed\xfe worker build 1")
	w.files.file("/bin/sh", 0o755, "\xcf\xfa\xed\xfe sh")
	w.files.file("/bin/bash", 0o755, "\xcf\xfa\xed\xfe bash")
	w.files.file("/opt/jobs/run.sh", 0o755, "#!/bin/sh\necho job\n")
	w.files.file("/opt/jobs/inline.sh", 0o755, "echo job\n")
	w.files.file(macServicePlistPath("/", "worker"), 0o644, "")
	w.files.setProgram("/usr/local/libexec/worker", "--serve")
	w.sign = func(string) (string, string) { return "designated => " + macCDHash + "\n", "" }
	w.in = &macInspector{Root: "/", Files: w.files, Run: macRunFunc(w.run)}
	return w
}

type macRunFunc func(name string, args ...string) ([]byte, error)

func (f macRunFunc) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	return f(name, args...)
}

func (w *macWorld) run(name string, args ...string) ([]byte, error) {
	w.runs = append(w.runs, name+" "+strings.Join(args, " "))
	switch name {
	case macDscl:
		if args[1] == "-list" {
			return []byte(fmt.Sprintf("_keylatch 300\n_kl_svc_worker %d\n%s", w.uid, w.others)), nil
		}
		if args[1] == "-read" && args[2] == "/Users/_kl_svc_worker" && w.uid >= 0 {
			return []byte(fmt.Sprintf("UniqueID: %d\n", w.uid)), nil
		}
		return nil, errors.New("no such key")
	case codesignBin:
		out, errText := w.sign(args[len(args)-1])
		if errText != "" {
			return []byte(errText), errors.New(errText)
		}
		return []byte(out), nil
	}
	return nil, fmt.Errorf("unexpected command %s", name)
}

func (w *macWorld) inspect(t *testing.T) UnitInfo {
	t.Helper()
	info, err := w.in.Inspect(context.Background(), "system", 501, "worker.service")
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestMacInspectorRecordsWhatTheServiceIs(t *testing.T) {
	w := newMacWorld()
	info := w.inspect(t)
	sum := sha256.Sum256(w.files.data["/usr/local/libexec/worker"])
	if info.Account != "_kl_svc_worker" || info.AccountUID != 301 || info.BinaryPath != "/usr/local/libexec/worker" ||
		info.BinarySHA256 != hex.EncodeToString(sum[:]) || info.CodeRequirement != macCDHash || info.ScriptPath != "" ||
		info.ExecStart != "/usr/local/libexec/worker --serve" || len(info.SHA256) != 64 || info.Transient {
		t.Fatalf("info = %+v", info)
	}
	again := w.inspect(t)
	if again.SHA256 != info.SHA256 {
		t.Fatal("the digest of an unchanged service changed")
	}
}

func TestMacInspectorDigestCoversEveryPart(t *testing.T) {
	base := newMacWorld().inspect(t).SHA256
	changes := map[string]func(w *macWorld){
		"the program's content": func(w *macWorld) {
			w.files.data["/usr/local/libexec/worker"] = []byte("\xcf\xfa\xed\xfe worker build 2")
		},
		"the program's arguments": func(w *macWorld) { w.files.setProgram("/usr/local/libexec/worker", "--serve", "--debug") },
		"the program's path": func(w *macWorld) {
			w.files.file("/usr/local/libexec/other", 0o755, "x")
			w.files.setProgram("/usr/local/libexec/other")
		},
		"the account being replaced": func(w *macWorld) { w.uid = 302 },
		"a symbolic link's target": func(w *macWorld) {
			w.files.link["/usr/local/libexec/worker"] = "/bin/sh"
		},
	}
	for name, change := range changes {
		w := newMacWorld()
		change(w)
		info, err := w.in.Inspect(context.Background(), "system", 501, "worker.service")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if info.SHA256 == base {
			t.Errorf("a change to %s leaves the digest as it was", name)
		}
	}
}

func TestMacInspectorCodeRequirement(t *testing.T) {
	t.Run("a certificate-signed program is pinned by its requirement", func(t *testing.T) {
		w := newMacWorld()
		const dr = `identifier "dev.example.worker" and anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345"`
		w.sign = func(string) (string, string) { return "Executable=/x\ndesignated => " + dr + "\n", "" }
		if info := w.inspect(t); info.CodeRequirement != dr {
			t.Fatalf("requirement = %q", info.CodeRequirement)
		}
	})
	t.Run("an unsigned program is pinned by its digest alone", func(t *testing.T) {
		w := newMacWorld()
		w.sign = func(p string) (string, string) { return "", p + ": code object is not signed at all" }
		if info := w.inspect(t); info.CodeRequirement != "" || info.BinarySHA256 == "" {
			t.Fatalf("info = %+v", info)
		}
	})
	t.Run("codesign failing otherwise stops the enrollment", func(t *testing.T) {
		w := newMacWorld()
		w.sign = func(string) (string, string) { return "", "codesign: killed" }
		if _, err := w.in.Inspect(context.Background(), "system", 501, "worker.service"); err == nil {
			t.Fatal("an unreadable signature was taken for no signature")
		}
	})
	t.Run("the requirement is read once per content", func(t *testing.T) {
		w := newMacWorld()
		w.inspect(t)
		w.inspect(t)
		n := 0
		for _, r := range w.runs {
			if strings.HasPrefix(r, codesignBin) {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("codesign ran %d times", n)
		}
	})
}

func TestMacInspectorScripts(t *testing.T) {
	t.Run("a script run through its interpreter line", func(t *testing.T) {
		w := newMacWorld()
		w.files.setProgram("/opt/jobs/run.sh")
		info := w.inspect(t)
		if info.BinaryPath != "/bin/sh" || info.ScriptPath != "/opt/jobs/run.sh" || info.ScriptSHA256 == "" || info.BinarySHA256 == "" || info.CodeRequirement != "" {
			t.Fatalf("info = %+v", info)
		}
		before := info.SHA256
		w.files.data["/opt/jobs/run.sh"] = []byte("#!/bin/sh\necho edited\n")
		if w.inspect(t).SHA256 == before {
			t.Fatal("an edited script leaves the digest as it was")
		}
	})
	t.Run("a script named after its interpreter", func(t *testing.T) {
		w := newMacWorld()
		w.files.setProgram("/bin/bash", "/opt/jobs/inline.sh")
		info := w.inspect(t)
		if info.BinaryPath != "/bin/bash" || info.ScriptPath != "/opt/jobs/inline.sh" || info.ScriptSHA256 == "" {
			t.Fatalf("info = %+v", info)
		}
	})
	t.Run("an interpreter given inline code has no script", func(t *testing.T) {
		w := newMacWorld()
		w.files.setProgram("/bin/sh", "-c", "echo hi")
		info := w.inspect(t)
		if info.ScriptPath != "" || info.BinaryPath != "/bin/sh" || info.CodeRequirement != macCDHash {
			t.Fatalf("info = %+v", info)
		}
	})
	t.Run("what cannot be pinned is refused", func(t *testing.T) {
		for name, program := range map[string][]string{
			"an interpreter found through env": {"/opt/jobs/envscript.sh"},
			"a script by a relative path":      {"/bin/sh", "run.sh"},
			"a module by name":                 {"/bin/sh", "-m", "mod"},
			"a script that is not there":       {"/bin/sh", "/opt/jobs/missing.sh"},
			"a relative program":               {"bin/worker"},
		} {
			w := newMacWorld()
			w.files.file("/opt/jobs/envscript.sh", 0o755, "#!/usr/bin/env python3\n")
			w.files.setProgram(program...)
			if _, err := w.in.Inspect(context.Background(), "system", 501, "worker.service"); err == nil {
				t.Errorf("%s was enrolled", name)
			}
		}
	})
}

func TestMacInspectorRefuses(t *testing.T) {
	cases := map[string]struct {
		change func(w *macWorld)
		scope  string
		unit   string
		reason string
	}{
		"the user scope":               {scope: "user", reason: "system scope"},
		"a unit that is not a service": {unit: "worker.timer", reason: "not a macOS service name"},
		"no account":                   {change: func(w *macWorld) { w.uid = -1 }, reason: "does not exist"},
		"an account below the range":   {change: func(w *macWorld) { w.uid = 70 }, reason: "service id range"},
		"an account of a person":       {change: func(w *macWorld) { w.uid = 501 }, reason: "service id range"},
		"an id another account holds":  {change: func(w *macWorld) { w.others = "_kl_svc_other 301\n" }, reason: "held by another account"},
		"a property list of the user":  {change: func(w *macWorld) { w.files.stat[macServicePlistPath("/", "worker")] = macStat{UID: 501, Mode: 0o644} }, reason: "owned by uid 501"},
		"a writable property list":     {change: func(w *macWorld) { w.files.stat[macServicePlistPath("/", "worker")] = macStat{Mode: 0o666} }, reason: "written by anyone"},
		"a property list that is a link": {change: func(w *macWorld) {
			w.files.stat[macServicePlistPath("/", "worker")] = macStat{Mode: fs.ModeSymlink | 0o777}
		}, reason: "not a regular file"},
		"a LaunchDaemons directory of a user": {change: func(w *macWorld) {
			w.files.stat["/Library/LaunchDaemons"] = macStat{UID: 501, Mode: fs.ModeDir | 0o755}
		}, reason: "owned by uid 501"},
		"a property list with another key": {change: func(w *macWorld) {
			w.files.data[macServicePlistPath("/", "worker")] = []byte(strings.Replace(string(macServicePlist("worker", []string{"/usr/local/libexec/worker", "--serve"})), "<key>RunAtLoad</key>", "<key>Program</key><string>/bin/sh</string><key>RunAtLoad</key>", 1))
		}, reason: "not the property list keylatch writes"},
		"a property list of another account": {change: func(w *macWorld) {
			w.files.data[macServicePlistPath("/", "worker")] = []byte(strings.ReplaceAll(string(macServicePlist("worker", []string{"/usr/local/libexec/worker", "--serve"})), "_kl_svc_worker", "root"))
		}, reason: "not the property list keylatch writes"},
		"a program a user owns": {change: func(w *macWorld) {
			w.files.stat["/usr/local/libexec/worker"] = macStat{UID: 501, Mode: 0o755}
		}, reason: "owned by uid 501"},
		"a program anyone can write": {change: func(w *macWorld) {
			w.files.stat["/usr/local/libexec/worker"] = macStat{Mode: 0o757}
		}, reason: "written by anyone"},
		"a program the admin group can write": {change: func(w *macWorld) {
			w.files.stat["/usr/local/libexec/worker"] = macStat{GID: 80, Mode: 0o775}
		}, reason: "group 80"},
		"a directory a user owns": {change: func(w *macWorld) {
			w.files.stat["/usr/local/libexec"] = macStat{UID: 501, Mode: fs.ModeDir | 0o755}
		}, reason: "owned by uid 501"},
		"a directory far above that anyone can write": {change: func(w *macWorld) {
			w.files.stat["/usr"] = macStat{Mode: fs.ModeDir | 0o777}
		}, reason: "written by anyone"},
		"a program that is a directory": {change: func(w *macWorld) {
			w.files.stat["/usr/local/libexec/worker"] = macStat{Mode: fs.ModeDir | 0o755}
		}, reason: "not a regular file"},
		"a program that is missing": {change: func(w *macWorld) {
			delete(w.files.stat, "/usr/local/libexec/worker")
		}, reason: "no such file"},
	}
	for name, tc := range cases {
		w := newMacWorld()
		if tc.change != nil {
			tc.change(w)
		}
		scope, unit := tc.scope, tc.unit
		if scope == "" {
			scope = "system"
		}
		if unit == "" {
			unit = "worker.service"
		}
		_, err := w.in.Inspect(context.Background(), scope, 501, unit)
		if err == nil {
			t.Errorf("%s was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.reason) && !strings.Contains(err.Error(), "file does not exist") {
			t.Errorf("%s: %q does not say %q", name, err, tc.reason)
		}
	}
	// A directory that only root owns may be written by the wheel group.
	w := newMacWorld()
	w.files.stat["/usr/local/libexec"] = macStat{GID: 0, Mode: fs.ModeDir | 0o775}
	w.inspect(t)
}

func macCaller(uid uint32, exe string) serviceCaller {
	return serviceCaller{UID: uid, Exe: exe, Audit: make([]byte, 32), ParentPID: 1}
}

func macEnrollment(owner uint32, scope string, recs ...unitRecord) Enrollment {
	return Enrollment{Connection: "app-db", Scope: scope, Owner: owner, Units: recs}
}

func macRecord(name string, uid uint32) unitRecord {
	return unitRecord{
		Unit: name + ".service", Account: MacServiceAccount(name), AccountUID: uid,
		BinaryPath: "/usr/local/libexec/" + name, BinarySHA256: strings.Repeat("ab", 32),
	}
}

func sameString(a, b string) bool { return a == b }

func TestMatchMacService(t *testing.T) {
	worker, other := macRecord("worker", 301), macRecord("other", 302)
	e, rec, why := matchMacService([]Enrollment{macEnrollment(501, "system", worker)}, macCaller(301, "/usr/local/libexec/worker"), sameString)
	if why != "" || rec.Unit != "worker.service" || e.Owner != 501 {
		t.Fatalf("the enrolled service = %+v %+v %q", e, rec, why)
	}
	if _, rec, why := matchMacService([]Enrollment{macEnrollment(501, "system", worker, other)}, macCaller(302, "/usr/local/libexec/other"), sameString); why != "" || rec.Unit != "other.service" {
		t.Fatalf("the second service = %+v %q", rec, why)
	}
	scripted := worker
	scripted.BinaryPath, scripted.ScriptPath = "/bin/sh", "/opt/jobs/run.sh"
	for _, exe := range []string{"/bin/sh", "/opt/jobs/run.sh"} {
		if _, _, why := matchMacService([]Enrollment{macEnrollment(501, "system", scripted)}, macCaller(301, exe), sameString); why != "" {
			t.Errorf("a script service whose process image is %s = %q", exe, why)
		}
	}

	// A process whose image the kernel does not name to this daemon is judged
	// by the pinned code requirement alone, and refused when there is none.
	pinned := worker
	pinned.CodeRequirement = macCDHash
	if _, _, why := matchMacService([]Enrollment{macEnrollment(501, "system", pinned)}, macCaller(301, ""), sameString); why != "" {
		t.Errorf("a pinned service whose image is unknown = %q", why)
	}
	if _, _, why := matchMacService([]Enrollment{macEnrollment(501, "system", pinned)}, macCaller(302, ""), sameString); why == "" {
		t.Error("another account was matched by its missing image")
	}

	refusals := map[string]struct {
		candidates []Enrollment
		caller     serviceCaller
		reason     string
	}{
		"the user's own process":               {[]Enrollment{macEnrollment(501, "system", worker)}, macCaller(501, "/usr/local/libexec/worker"), "does not run as a service account"},
		"root":                                 {[]Enrollment{macEnrollment(501, "system", worker)}, macCaller(0, "/usr/local/libexec/worker"), "does not run as a service account"},
		"the broker's own account":             {[]Enrollment{macEnrollment(501, "system", worker)}, macCaller(300, "/usr/local/libexec/worker"), "no service with this account"},
		"another service's account":            {[]Enrollment{macEnrollment(501, "system", worker)}, macCaller(302, "/usr/local/libexec/worker"), "no service with this account"},
		"an account nobody enrolled":           {[]Enrollment{macEnrollment(501, "system", worker)}, macCaller(399, "/usr/local/libexec/worker"), "no service with this account"},
		"a record with no account":             {[]Enrollment{macEnrollment(501, "system", unitRecord{Unit: "worker.service", AccountUID: 301, BinaryPath: "/x"})}, macCaller(301, "/x"), "no service with this account"},
		"another program under the account":    {[]Enrollment{macEnrollment(501, "system", worker)}, macCaller(301, "/bin/sh"), "not the program"},
		"a process whose image is unknown":     {[]Enrollment{macEnrollment(501, "system", worker)}, macCaller(301, ""), "not the program"},
		"a user-scope enrollment":              {[]Enrollment{macEnrollment(501, "user", worker)}, macCaller(301, "/usr/local/libexec/worker"), "system scope"},
		"the service enrolled by two accounts": {[]Enrollment{macEnrollment(501, "system", worker), macEnrollment(502, "system", worker)}, macCaller(301, "/usr/local/libexec/worker"), "more than one"},
	}
	// Another process of the account is not the service launchd started.
	child := macCaller(301, "/usr/local/libexec/worker")
	child.ParentPID = 4242
	if _, _, why := matchMacService([]Enrollment{macEnrollment(501, "system", worker)}, child, sameString); !strings.Contains(why, "not started by launchd") {
		t.Errorf("a child of another process = %q", why)
	}
	for name, tc := range refusals {
		if _, _, why := matchMacService(tc.candidates, tc.caller, sameString); !strings.Contains(why, tc.reason) {
			t.Errorf("%s: reason %q, want one with %q", name, why, tc.reason)
		}
	}
}

// macBindRig is a broker with a service enrolled, as the release path sees it.
type macBindRig struct {
	h     *harness
	units *fakeUnits
	rec   unitRecord
	ok    func(audit []byte, requirement string) error
	asked []string
}

var macHostCaller = callerkind.Result{Kind: callerkind.Host}

func newMacBindRig(t *testing.T) *macBindRig {
	t.Helper()
	info := UnitInfo{
		FragmentPath: "/Library/LaunchDaemons/dev.keylatch.svc.worker.plist", ExecStart: "/usr/local/libexec/worker --serve",
		BinaryPath: "/usr/local/libexec/worker", BinarySHA256: strings.Repeat("ab", 32), SHA256: strings.Repeat("cd", 32),
		Account: "_kl_svc_worker", AccountUID: 301, CodeRequirement: macCDHash,
	}
	units := &fakeUnits{info: map[string]UnitInfo{"worker.service": info}}
	r := &macBindRig{h: newHarness(t, func(c *Config) { c.Units = units }), units: units}
	r.rec = unitRecord{
		Unit: "worker.service", SHA256: info.SHA256, ExecStart: info.ExecStart, BinaryPath: info.BinaryPath, BinarySHA256: info.BinarySHA256,
		Account: info.Account, AccountUID: info.AccountUID, CodeRequirement: info.CodeRequirement,
	}
	if err := r.h.srv.services().put(Enrollment{Connection: "app-db", Scope: "system", Owner: 501, Units: []unitRecord{r.rec}}, false); err != nil {
		t.Fatal(err)
	}
	r.ok = func(_ []byte, req string) error { r.asked = append(r.asked, req); return nil }
	return r
}

func (r *macBindRig) bind(c serviceCaller) *brokerapi.Response {
	_, _, refused := r.h.srv.bindMacService(context.Background(), c, macHostCaller,
		brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: "app-db", Capability: make([]byte, 32)}},
		sameString, func(a []byte, req string) error { return r.ok(a, req) })
	return refused
}

func TestBindMacService(t *testing.T) {
	r := newMacBindRig(t)
	good := macCaller(301, "/usr/local/libexec/worker")
	good.Audit = []byte(strings.Repeat("t", 32))
	if refused := r.bind(good); refused != nil {
		t.Fatalf("the enrolled service was refused: %+v", refused)
	}
	if len(r.asked) != 1 || r.asked[0] != macCDHash {
		t.Fatalf("the code requirement was asked as %q", r.asked)
	}

	t.Run("the user's own process", func(t *testing.T) {
		if r.bind(macCaller(501, "/usr/local/libexec/worker")) == nil {
			t.Fatal("a process of the user was released the credential")
		}
	})
	t.Run("another service's account", func(t *testing.T) {
		if r.bind(macCaller(302, "/usr/local/libexec/worker")) == nil {
			t.Fatal("another account was released the credential")
		}
	})
	t.Run("the broker's own account", func(t *testing.T) {
		if r.bind(macCaller(300, "/usr/local/libexec/worker")) == nil {
			t.Fatal("the broker's account was released the credential")
		}
	})
	t.Run("a connection nobody enrolled", func(t *testing.T) {
		_, _, refused := r.h.srv.bindMacService(context.Background(), good, macHostCaller,
			brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: "other-db", Capability: make([]byte, 32)}},
			sameString, r.ok)
		if refused == nil {
			t.Fatal("a connection with no enrollment was released")
		}
	})
	t.Run("a program changed since enrollment", func(t *testing.T) {
		info := r.units.info["worker.service"]
		changed := info
		changed.SHA256 = strings.Repeat("ee", 32)
		r.units.info["worker.service"] = changed
		defer func() { r.units.info["worker.service"] = info }()
		if r.bind(good) == nil {
			t.Fatal("a changed program was released the credential")
		}
	})
	t.Run("a service that cannot be inspected", func(t *testing.T) {
		r.units.err = errors.New("the program is writable")
		defer func() { r.units.err = nil }()
		if r.bind(good) == nil {
			t.Fatal("a service that cannot be inspected was released the credential")
		}
	})
	t.Run("a binary that was re-signed or modified", func(t *testing.T) {
		r.ok = func([]byte, string) error {
			return errors.New("check the running code against the requirement: status -67050")
		}
		defer func() { r.ok = func(_ []byte, req string) error { r.asked = append(r.asked, req); return nil } }()
		before := r.h.rec.count(audit.ActionSecurityBlock)
		if r.bind(good) == nil {
			t.Fatal("code that fails its requirement was released the credential")
		}
		if r.h.rec.count(audit.ActionSecurityBlock) <= before {
			t.Fatal("the refusal was not audited")
		}
	})
	t.Run("a script pin needs no code requirement", func(t *testing.T) {
		r := newMacBindRig(t)
		r.rec.CodeRequirement = ""
		info := r.units.info["worker.service"]
		info.CodeRequirement = ""
		r.units.info["worker.service"] = info
		if err := r.h.srv.services().put(Enrollment{Connection: "app-db", Scope: "system", Owner: 501, Units: []unitRecord{r.rec}}, false); err != nil {
			t.Fatal(err)
		}
		r.ok = func([]byte, string) error { t.Fatal("a requirement was checked for a service with none"); return nil }
		if refused := r.bind(good); refused != nil {
			t.Fatalf("refused: %+v", refused)
		}
	})
}

func TestMacIdentifierRoutesServiceAccountsToTheReleaseOnly(t *testing.T) {
	for uid, want := range map[uint32]bool{501: false, 502: false, 1000: false, 300: true, 301: true, 399: true, 400: false, 0: false, 70: false} {
		sys := goodMac()
		sys.uid = uid
		sys.tok = auditToken{uid, uid, 20, uid, 20, 777, 100005, 3}
		id, err := MacIdentifier{Sys: sys}.Identify(nil)
		if err != nil {
			t.Fatal(err)
		}
		if id.ServiceOnly != want {
			t.Errorf("uid %d: ServiceOnly = %v, want %v", uid, id.ServiceOnly, want)
		}
		if p, ok := id.pin.(*macPin); !ok || p.tok != sys.tok {
			t.Errorf("uid %d: the pin does not hold the audit token", uid)
		}
		id.Close()
	}
}
