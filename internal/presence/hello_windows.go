//go:build windows

package presence

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Windows Hello is an optional upgrade over the secure-desktop password. The
// user's key lives in the Passport key storage provider and signs only after
// the person gestures (face, fingerprint or PIN), each time. The client signs a
// challenge that names the operation; the broker verifies the signature with
// the public key an administrator enrolled for that account.
//
// The WinRT API has no Go binding, so the calls run in the system's
// PowerShell, the way consentScript does. Only fixed text and a base64 string
// reach the script.

const (
	helloCredential = "keylatch-presence" //nolint:gosec // G101: the name of the Hello credential, not a secret
	helloDomain     = "keylatch-hello-v1"
	helloNonceLen   = 32
	// helloVersion starts every Windows Hello answer.
	helloVersion = 2
	// HelloMaxAge is how far an answer's time may differ from the broker's.
	HelloMaxAge = 60 * time.Second
)

const helloScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation` + "`" + `1'
})[0]
function Await($op, $type) {
  $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op))
  [void]$task.Wait(-1)
  $task.Result
}
[void][Windows.Security.Credentials.KeyCredentialManager, Windows.Security.Credentials, ContentType = WindowsRuntime]
[void][Windows.Security.Credentials.KeyCredentialRetrievalResult, Windows.Security.Credentials, ContentType = WindowsRuntime]
[void][Windows.Security.Credentials.KeyCredentialOperationResult, Windows.Security.Credentials, ContentType = WindowsRuntime]
[void][Windows.Security.Cryptography.CryptographicBuffer, Windows.Security.Cryptography, ContentType = WindowsRuntime]
$name = 'keylatch-presence'
$mode = '%s'
if ($mode -eq 'supported') {
  Write-Output (Await ([Windows.Security.Credentials.KeyCredentialManager]::IsSupportedAsync()) ([bool]))
  exit 0
}
$r = Await ([Windows.Security.Credentials.KeyCredentialManager]::OpenAsync($name)) ([Windows.Security.Credentials.KeyCredentialRetrievalResult])
if ($r.Status -eq 'NotFound' -and $mode -eq 'public') {
  $r = Await ([Windows.Security.Credentials.KeyCredentialManager]::RequestCreateAsync($name, [Windows.Security.Credentials.KeyCredentialCreationOption]::FailIfExists)) ([Windows.Security.Credentials.KeyCredentialRetrievalResult])
}
if ($r.Status -ne 'Success') { Write-Output ('status=' + $r.Status); exit 0 }
if ($mode -eq 'public') {
  Write-Output ('public=' + [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($r.Credential.RetrievePublicKey()))
  exit 0
}
$data = [Windows.Security.Cryptography.CryptographicBuffer]::DecodeFromBase64String('%s')
$s = Await ($r.Credential.RequestSignAsync($data)) ([Windows.Security.Credentials.KeyCredentialOperationResult])
if ($s.Status -ne 'Success') { Write-Output ('status=' + $s.Status); exit 0 }
Write-Output ('signature=' + [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($s.Result))
`

const powershell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

// ErrHelloDeclined means the person did not complete the Windows Hello gesture.
var ErrHelloDeclined = errors.New("presence: Windows Hello did not approve")

func runHello(ctx context.Context, mode, data string) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, powershell, "-NoProfile", "-NonInteractive", "-Command", "-") //nolint:gosec // fixed binary path
	cmd.Stdin = strings.NewReader(fmt.Sprintf(helloScript, mode, data))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: Windows Hello could not be reached: %v", ErrUnavailable, err)
	}
	res := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			res[k] = v
		} else if line != "" {
			res["value"] = line
		}
	}
	return res, nil
}

// HelloAvailable reports whether this machine has Windows Hello set up for
// the signed-in user.
func HelloAvailable(ctx context.Context) bool {
	res, err := runHello(ctx, "supported", "")
	return err == nil && strings.EqualFold(res["value"], "True")
}

// HelloPublicKey returns the user's Windows Hello public key as PEM, creating
// the key when the user has none. An administrator enrolls it for the account.
func HelloPublicKey(ctx context.Context) ([]byte, error) {
	res, err := runHello(ctx, "public", "")
	if err != nil {
		return nil, err
	}
	if st := res["status"]; st != "" {
		return nil, fmt.Errorf("%w: Windows Hello reported %s", ErrUnavailable, st)
	}
	der, err := base64.StdEncoding.DecodeString(res["public"])
	if err != nil || len(der) == 0 {
		return nil, fmt.Errorf("%w: Windows Hello returned no public key", ErrUnavailable)
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return nil, fmt.Errorf("%w: Windows Hello returned an unreadable public key", ErrUnavailable)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// IsHelloAnswer reports whether b is an answer made by HelloAnswer.
func IsHelloAnswer(b []byte) bool { return len(b) > 0 && b[0] == helloVersion }

// HelloMessage is the byte string the Hello key signs: domain separated, and
// bound to the nonce, the time and the operation the person is shown.
func HelloMessage(nonce []byte, at int64, action, summary string) []byte {
	var b []byte
	put := func(p []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p))) //nolint:gosec // G115: bounded by the request size
		b = append(b, p...)
	}
	put([]byte(helloDomain))
	put(nonce)
	put(binary.BigEndian.AppendUint64(nil, uint64(at))) //nolint:gosec // G115: a Unix time
	put([]byte(action))
	put([]byte(summary))
	return b
}

// HelloAnswer asks the person to approve action with Windows Hello and returns
// the signed answer for the broker. summary is what the signature is bound to:
// the broker verifies with the digest of the request being approved. It shows
// the Windows Hello prompt and blocks until it is answered or ctx ends.
func HelloAnswer(ctx context.Context, action, summary string) ([]byte, error) {
	nonce := make([]byte, helloNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	at := time.Now().Unix()
	msg := HelloMessage(nonce, at, action, summary)
	res, err := runHello(ctx, "sign", base64.StdEncoding.EncodeToString(msg))
	if err != nil {
		return nil, err
	}
	if st := res["status"]; st != "" {
		if st == "UserCanceled" || st == "UserPrefersPassword" {
			return nil, ErrHelloDeclined
		}
		return nil, fmt.Errorf("%w: Windows Hello reported %s", ErrUnavailable, st)
	}
	sig, err := base64.StdEncoding.DecodeString(res["signature"])
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("%w: Windows Hello returned no signature", ErrUnavailable)
	}
	b := []byte{helloVersion}
	b = append(b, nonce...)
	b = binary.BigEndian.AppendUint64(b, uint64(at)) //nolint:gosec // G115: a Unix time
	return append(b, sig...), nil
}

// VerifyHello checks an answer made by HelloAnswer against the enrolled
// public key for the operation the broker described. It returns the answer's
// nonce so the caller can refuse a repeat.
func VerifyHello(pub *rsa.PublicKey, answer []byte, action, summary string, now time.Time) (nonce []byte, err error) {
	if len(answer) < 1+helloNonceLen+8+1 || answer[0] != helloVersion {
		return nil, errors.New("presence: the Windows Hello answer is not in a known format")
	}
	nonce = answer[1 : 1+helloNonceLen]
	at := int64(binary.BigEndian.Uint64(answer[1+helloNonceLen:])) //nolint:gosec // G115: a Unix time
	sig := answer[1+helloNonceLen+8:]
	if d := now.Sub(time.Unix(at, 0)); d > HelloMaxAge || d < -HelloMaxAge {
		return nil, errors.New("presence: the Windows Hello answer is out of date")
	}
	sum := sha256.Sum256(HelloMessage(nonce, at, action, summary))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
		return nil, ErrHelloDeclined
	}
	return nonce, nil
}
