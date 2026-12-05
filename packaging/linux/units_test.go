package linuxpkg

import (
	"strings"
	"testing"
)

// directives parses a unit file into section -> key -> values.
func directives(t *testing.T, name string) map[string]map[string][]string {
	t.Helper()
	b, err := Files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string][]string{}
	section := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			section = strings.Trim(line, "[]")
			out[section] = map[string][]string{}
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("%s: %q is not a directive", name, line)
			}
			out[section][k] = append(out[section][k], v)
		}
	}
	return out
}

func TestBrokerServiceIsHardened(t *testing.T) {
	svc := directives(t, "systemd/keylatchd.service")["Service"]
	for k, want := range map[string]string{
		"User":                    "keylatch",
		"StateDirectory":          "keylatch",
		"StateDirectoryMode":      "0700",
		"ProtectSystem":           "strict",
		"ProtectHome":             "yes",
		"NoNewPrivileges":         "yes",
		"PrivateTmp":              "yes",
		"PrivateDevices":          "yes",
		"MemoryDenyWriteExecute":  "yes",
		"RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
		"SystemCallFilter":        "@system-service",
		"LoadCredentialEncrypted": "keylatch-root:/etc/keylatch/root.cred",
		"CapabilityBoundingSet":   "",
		"LockPersonality":         "yes",
		"RestrictNamespaces":      "yes",
		"RestrictSUIDSGID":        "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectControlGroups":    "yes",
		"SystemCallArchitectures": "native",
		"UMask":                   "0077",
		"ExecStart":               "/usr/bin/keylatchd broker",
	} {
		if got := svc[k]; len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	// The directory of the socket is the socket unit's, and root's.
	for _, k := range []string{"RuntimeDirectory", "RuntimeDirectoryMode", "RuntimeDirectoryPreserve"} {
		if got := svc[k]; len(got) != 0 {
			t.Errorf("%s = %q: a runtime directory of the service would be owned by its account, which could then replace the socket", k, got)
		}
	}
	// The daemon identifies peers through /proc, so other users' processes must stay visible.
	if got := svc["ProtectProc"]; len(got) != 0 {
		t.Errorf("ProtectProc = %q: hiding processes would blind the daemon's peer identification", got)
	}
}

func TestSandboxHelperHoldsOnlyTheCapabilitiesToSwitchAccounts(t *testing.T) {
	svc := directives(t, "systemd/keylatch-sandbox.service")["Service"]
	if got := svc["User"]; len(got) != 0 {
		t.Errorf("User = %q: the unit runs as root by default, and naming root was seen to leave the helper without CAP_SETUID", got)
	}
	for k, want := range map[string]string{
		"ExecStart":               "@/usr/bin/keylatch keylatch-sandbox-helper",
		"CapabilityBoundingSet":   "CAP_SETUID CAP_SETGID",
		"AmbientCapabilities":     "",
		"NoNewPrivileges":         "yes",
		"ProtectSystem":           "strict",
		"ReadWritePaths":          "-/home",
		"ProtectHome":             "no",
		"PrivateTmp":              "yes",
		"PrivateDevices":          "yes",
		"RestrictSUIDSGID":        "yes",
		"LockPersonality":         "yes",
		"RestrictRealtime":        "yes",
		"ProtectKernelModules":    "yes",
		"ProtectClock":            "yes",
		"ProtectControlGroups":    "yes",
		"RemoveIPC":               "yes",
		"SystemCallArchitectures": "native",
		"UMask":                   "0077",
		"RuntimeDirectoryMode":    "0711",
		"RestrictNamespaces":      "user mnt pid ipc uts net cgroup",
		"SystemCallFilter":        "@system-service @mount @sandbox sethostname",
		"RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"MemoryDenyWriteExecute":  "no",
		"InaccessiblePaths":       "-/root -/boot -/etc/keylatch -/run/keylatch -/etc/shadow -/etc/gshadow -/etc/sudoers -/etc/sudoers.d -/etc/sssd -/etc/ssh -/etc/ssl/private -/etc/NetworkManager/system-connections -/etc/wireguard -/etc/openvpn -/var/spool -/var/backups -/var/log -/etc/pki/tls/private -/etc/letsencrypt -/etc/krb5.keytab -/etc/docker -/etc/mysql -/etc/kubernetes -/etc/rancher -/etc/ipsec.secrets -/etc/ipsec.d -/etc/samba -/etc/security/opasswd -/var/cache -/var/www",
		"TemporaryFileSystem":     "/var/lib:ro",
		"BindReadOnlyPaths":       "-/var/lib/sss -/var/lib/extrausers",
		"TasksMax":                "8192",
		"MemoryMax":               "75%",
	} {
		if got := svc[k]; len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	// Root without the capability to read or write what its permissions do not
	// let it, or to change who owns a file: the helper holds no more than it needs.
	caps := svc["CapabilityBoundingSet"][0]
	for _, c := range []string{"CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_SYS_ADMIN", "CAP_CHOWN", "CAP_FOWNER", "CAP_SYS_PTRACE", "CAP_SETPCAP"} {
		if strings.Contains(caps, c) {
			t.Errorf("the helper holds %s", c)
		}
	}
	// The sandbox mounts its own /proc, which the kernel refuses when files of
	// /proc are mounted over in the namespace it starts from.
	for _, k := range []string{"ProcSubset", "ProtectHostname", "ProtectKernelTunables", "ProtectKernelLogs", "ProtectProc"} {
		if got := svc[k]; len(got) != 0 {
			t.Errorf("%s = %q: the sandbox could not mount its /proc", k, got)
		}
	}
	// The helper holds no key and no credential.
	for _, k := range []string{"LoadCredentialEncrypted", "LoadCredential", "StateDirectory"} {
		if got := svc[k]; len(got) != 0 {
			t.Errorf("%s = %q: the helper must not hold the broker's keys or state", k, got)
		}
	}
}

func TestBrokerDaemonKeepsItsHardening(t *testing.T) {
	// The daemon that holds the keys never gets the exceptions the sandbox needs.
	svc := directives(t, "systemd/keylatchd.service")["Service"]
	for k, want := range map[string]string{
		"RestrictNamespaces":     "yes",
		"MemoryDenyWriteExecute": "yes",
		"ProtectHome":            "yes",
		"ProtectSystem":          "strict",
		"ProtectHostname":        "yes",
		"ProcSubset":             "pid",
		"SystemCallFilter":       "@system-service",
	} {
		if got := svc[k]; len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestSandboxSocketIsClosedToEveryoneButTheBroker(t *testing.T) {
	d := directives(t, "systemd/keylatch-sandbox.socket")
	sock := d["Socket"]
	for k, want := range map[string]string{
		"ListenStream":  "/run/keylatch-sandbox/sandbox.sock",
		"SocketMode":    "0660",
		"DirectoryMode": "0711",
		"SocketUser":    "root",
		"SocketGroup":   "keylatch",
		"Service":       "keylatch-sandbox.service",
		"Accept":        "no",
	} {
		if got := sock[k]; len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	unit := directives(t, "systemd/keylatch-sandbox.service")
	if got := unit["Unit"]["Requires"]; len(got) != 1 || got[0] != "keylatch-sandbox.socket" {
		t.Errorf("the helper must require its socket: %q", got)
	}
	b, err := Files.ReadFile("sysusers.d/keylatch.conf")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "keylatch-sandbox") {
		t.Errorf("the helper runs as the user a run is for, not as an account of its own:\n%s", b)
	}
	// The socket's directory has the mode its service gives its runtime
	// directory.
	svc := directives(t, "systemd/keylatch-sandbox.service")["Service"]
	if got := svc["RuntimeDirectoryMode"]; len(got) != 1 || got[0] != sock["DirectoryMode"][0] {
		t.Errorf("RuntimeDirectoryMode = %q, DirectoryMode = %q", got, sock["DirectoryMode"])
	}
}

func TestBrokerSocketIsWorldConnectableAndActivated(t *testing.T) {
	d := directives(t, "systemd/keylatchd.socket")
	sock := d["Socket"]
	if got := sock["ListenStream"]; len(got) != 1 || got[0] != "/run/keylatch/broker.sock" {
		t.Errorf("ListenStream = %q", got)
	}
	if got := sock["SocketMode"]; len(got) != 1 || got[0] != "0666" {
		t.Errorf("SocketMode = %q: the daemon authenticates peers itself, so any user may connect", got)
	}
	svc := directives(t, "systemd/keylatchd.service")
	if got := svc["Unit"]["Requires"]; len(got) != 1 || got[0] != "keylatchd.socket" {
		t.Errorf("the service must require its socket: %q", got)
	}
}

func TestSysusersAndPolkitFiles(t *testing.T) {
	b, err := Files.ReadFile("sysusers.d/keylatch.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "u keylatch ") || !strings.Contains(string(b), "/usr/sbin/nologin") {
		t.Errorf("sysusers entry:\n%s", b)
	}
	p, err := Files.ReadFile("polkit/dev.keylatch.policy")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p), `id="dev.keylatch.privileged"`) || !strings.Contains(string(p), "auth_self") || strings.Contains(string(p), "auth_self_keep") || strings.Contains(string(p), "auth_admin_keep") {
		t.Errorf("polkit policy must ask for the user's own password and never retain it:\n%s", p)
	}
	if !strings.Contains(string(p), `<annotate key="org.freedesktop.policykit.owner">unix-user:keylatch</annotate>`) {
		t.Error("only the dedicated broker account must own authorization queries")
	}
}
