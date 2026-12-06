//go:build windows

package winprompt

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// creduiwinInCredOnly shows only the credential in the input buffer, so the
	// prompt offers the requester's account and no other.
	creduiwinInCredOnly = 0x20
	// creduiwinSecurePrompt asks for the prompt on the secure desktop.
	creduiwinSecurePrompt = 0x1000
)

var (
	credui                  = windows.NewLazySystemDLL("credui.dll")
	procCredPrompt          = credui.NewProc("CredUIPromptForWindowsCredentialsW")
	procCredPack            = credui.NewProc("CredPackAuthenticationBufferW")
	procCredUnpack          = credui.NewProc("CredUnPackAuthenticationBufferW")
	errBufferTooSmall error = windows.ERROR_INSUFFICIENT_BUFFER
)

type credUIInfo struct {
	size      uint32
	parent    windows.Handle
	message   *uint16
	caption   *uint16
	hbmBanner windows.Handle
}

// CredUI is the system's own credential prompt, asked for on the secure
// desktop.
type CredUI struct{}

// CredUIUnavailable reports the specific errors that mean the credential prompt
// cannot run in this context (the helper's session and desktop), so the plain
// dialog may be used instead. A cancel or a timeout is not one of them.
func CredUIUnavailable(err error) bool {
	for _, e := range []windows.Errno{windows.ERROR_NOT_SUPPORTED, windows.ERROR_INVALID_FLAGS, windows.ERROR_NO_SUCH_LOGON_SESSION} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Prompt implements Prompter.
func (CredUI) Prompt(ctx context.Context, account, text string) ([]byte, error) {
	type result struct {
		pw  []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		pw, err := credUIPrompt(account, text)
		done <- result{pw, err}
	}()
	select {
	case r := <-done:
		return r.pw, r.err
	case <-ctx.Done():
		go func() {
			if r := <-done; r.pw != nil {
				clear(r.pw)
			}
		}()
		return nil, ctx.Err()
	}
}

func credUIPrompt(account, text string) ([]byte, error) {
	in, err := packCredential(account)
	if err != nil {
		return nil, err
	}
	msg, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return nil, err
	}
	caption, _ := windows.UTF16PtrFromString("keylatch")
	info := credUIInfo{message: msg, caption: caption}
	info.size = uint32(unsafe.Sizeof(info))
	var (
		pkg     uint32
		out     unsafe.Pointer
		outSize uint32
		save    int32
	)
	r, _, _ := procCredPrompt.Call(uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&pkg)),
		uintptr(unsafe.Pointer(&in[0])), uintptr(len(in)),
		uintptr(unsafe.Pointer(&out)), uintptr(unsafe.Pointer(&outSize)), uintptr(unsafe.Pointer(&save)),
		creduiwinSecurePrompt|creduiwinInCredOnly)
	switch r {
	case 0:
	case uintptr(windows.ERROR_CANCELLED):
		return nil, ErrCancelled
	default:
		return nil, fmt.Errorf("the credential prompt failed: %w", windows.Errno(r))
	}
	defer func() {
		clear(unsafe.Slice((*byte)(out), outSize))
		windows.CoTaskMemFree(out)
	}()

	var user, domain, pass [514]uint16
	defer clear(pass[:])
	userLen, domLen, passLen := uint32(len(user)), uint32(len(domain)), uint32(len(pass))
	ok, _, callErr := procCredUnpack.Call(0, uintptr(out), uintptr(outSize),
		uintptr(unsafe.Pointer(&user[0])), uintptr(unsafe.Pointer(&userLen)),
		uintptr(unsafe.Pointer(&domain[0])), uintptr(unsafe.Pointer(&domLen)),
		uintptr(unsafe.Pointer(&pass[0])), uintptr(unsafe.Pointer(&passLen)))
	if ok == 0 {
		return nil, fmt.Errorf("the answer to the credential prompt could not be read: %w", callErr)
	}
	return utf8Of(pass[:max(int(passLen)-1, 0)]), nil
}

// packCredential makes the input buffer that offers one account with no
// password.
func packCredential(account string) ([]byte, error) {
	user, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return nil, err
	}
	empty, _ := windows.UTF16PtrFromString("")
	var size uint32
	r, _, callErr := procCredPack.Call(0, uintptr(unsafe.Pointer(user)), uintptr(unsafe.Pointer(empty)), 0, uintptr(unsafe.Pointer(&size)))
	if r == 0 && !errors.Is(callErr, errBufferTooSmall) {
		return nil, fmt.Errorf("pack the account for the prompt: %w", callErr)
	}
	buf := make([]byte, size)
	if r, _, callErr = procCredPack.Call(0, uintptr(unsafe.Pointer(user)), uintptr(unsafe.Pointer(empty)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, fmt.Errorf("pack the account for the prompt: %w", callErr)
	}
	return buf, nil
}

// utf8Of converts a UTF-16 buffer to UTF-8 bytes without building a string.
func utf8Of(u []uint16) []byte {
	var out []byte
	for _, r := range utf16.Decode(u) {
		out = utf8.AppendRune(out, r)
	}
	return out
}
