//go:build windows

package presence

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These probes settle whether Windows Hello (KeyCredentialManager) works from
// an ordinary program that is neither signed nor packaged. They compile a
// small .NET program with the compiler that ships with Windows, so the program
// that calls Hello has no signature and no package identity, exactly like
// keylatch.exe in an unsigned build. They never run unless asked:
//
//	KEYLATCH_PRESENCE_PROBE=1 go test ./internal/presence -run Hello -v
//	    Checks that the Hello API can be reached from the unsigned program
//	    and reports whether this machine has Hello set up. Safe for a hosted
//	    CI runner, which has no Hello hardware.
//	KEYLATCH_PRESENCE_PROBE=interactive go test ./internal/presence -run Hello -v
//	    Also creates a Hello key and signs a challenge with it. Run it on a
//	    machine with Hello set up; answer the Hello prompt.

const helloProbeSource = `
using System;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;

static class Probe {
	const string Asm = ", Windows, ContentType=WindowsRuntime";

	static Type T(string name) { return Type.GetType(name + Asm); }

	static object Await(object op) {
		Type iface = op.GetType().GetInterfaces().First(i => i.IsGenericType && i.Name == "IAsyncOperation` + "`" + `1");
		MethodInfo asTask = typeof(System.WindowsRuntimeSystemExtensions).GetMethods()
			.First(m => m.Name == "AsTask" && m.GetParameters().Length == 1 && m.GetParameters()[0].ParameterType.Name == "IAsyncOperation` + "`" + `1")
			.MakeGenericMethod(iface.GetGenericArguments());
		object task = asTask.Invoke(null, new object[] { op });
		((Task)task).Wait();
		return task.GetType().GetProperty("Result").GetValue(task);
	}

	static object Call(Type t, string method, params object[] args) {
		return t.GetMethod(method).Invoke(null, args);
	}

	static object Prop(object o, string name) { return o.GetType().GetProperty(name).GetValue(o); }

	static int Main(string[] args) {
		try {
			Type mgr = T("Windows.Security.Credentials.KeyCredentialManager");
			Console.WriteLine("supported=" + Await(Call(mgr, "IsSupportedAsync")));
			if (args.Length > 0 && args[0] == "sign") {
				object replace = Enum.ToObject(T("Windows.Security.Credentials.KeyCredentialCreationOption"), 0);
				object created = Await(Call(mgr, "RequestCreateAsync", "keylatch-probe", replace));
				object status = Prop(created, "Status");
				Console.WriteLine("create_status=" + status);
				if (status.ToString() == "Success") {
					Type crypto = T("Windows.Security.Cryptography.CryptographicBuffer");
					object utf8 = Enum.ToObject(T("Windows.Security.Cryptography.BinaryStringEncoding"), 0);
					object challenge = Call(crypto, "ConvertStringToBinary", "keylatch probe challenge", utf8);
					object cred = Prop(created, "Credential");
					object signed = Await(cred.GetType().GetMethod("RequestSignAsync").Invoke(cred, new object[] { challenge }));
					Console.WriteLine("sign_status=" + Prop(signed, "Status"));
				}
				Await(Call(mgr, "DeleteAsync", "keylatch-probe"));
			}
			return 0;
		} catch (Exception e) {
			Exception x = e is TargetInvocationException && e.InnerException != null ? e.InnerException : e;
			Console.WriteLine("exception=" + x.GetType().Name + " hresult=0x" + x.HResult.ToString("x8") + " " + x.Message.Replace("\n", " "));
			return 1;
		}
	}
}
`

func TestHelloFromUnsignedProgram(t *testing.T) {
	mode := os.Getenv("KEYLATCH_PRESENCE_PROBE")
	if mode == "" {
		t.Skip("Presence probe is off; set KEYLATCH_PRESENCE_PROBE=1 to check Windows Hello from an unsigned program.")
	}
	csc := filepath.Join(os.Getenv("WINDIR"), "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe")
	if _, err := os.Stat(csc); err != nil {
		t.Skip("The Windows Hello probe needs the .NET Framework compiler that ships with Windows; it was not found on this machine.")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "hello.cs")
	if err := os.WriteFile(src, []byte(helloProbeSource), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "hello.exe")
	rt := filepath.Join(filepath.Dir(csc), "System.Runtime.WindowsRuntime.dll")
	if out, err := exec.Command(csc, "/nologo", "/out:"+exe, "/r:"+rt, "/r:Microsoft.CSharp.dll", src).CombinedOutput(); err != nil { //nolint:gosec // fixed compiler path, test-owned files
		t.Fatalf("building the probe failed: %v\n%s", err, out)
	}

	args := []string{}
	timeout := 2 * time.Minute
	if mode == "interactive" {
		args = append(args, "sign")
		timeout = 5 * time.Minute
		t.Log("Answer the Windows Hello prompt when it appears.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...) //nolint:gosec // the program built above
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	got := strings.TrimSpace(out.String())
	t.Logf("unsigned, unpackaged program reported: %s", strings.ReplaceAll(got, "\r\n", " | "))
	if err != nil {
		t.Fatalf("the Windows Hello API could not be used from an unsigned, unpackaged program: %v", err)
	}
	if mode == "interactive" && !strings.Contains(got, "sign_status=Success") {
		t.Fatalf("Windows Hello did not sign the challenge: %s", got)
	}
}
