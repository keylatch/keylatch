//go:build windows

package winprompt

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Dialog is a plain Win32 password dialog, used where the system's credential
// prompt cannot run in the helper's context.
type Dialog struct{}

const (
	wsPopup      = 0x80000000
	wsCaption    = 0x00C00000
	wsSysMenu    = 0x00080000
	wsVisible    = 0x10000000
	wsChild      = 0x40000000
	wsTabStop    = 0x00010000
	wsBorder     = 0x00800000
	wsExTopmost  = 0x00000008
	esPassword   = 0x0020
	esAutoHScrl  = 0x0080
	bsDefPush    = 0x0001
	wmCommand    = 0x0111
	wmClose      = 0x0010
	wmDestroy    = 0x0002
	swShow       = 5
	idEdit       = 100
	idOK         = 1
	idCancel     = 2
	colorWindow  = 5
	idcArrow     = 32512
	smCxScreen   = 0
	smCyScreen   = 1
	dialogWidth  = 440
	dialogHeight = 210
)

var (
	procRegisterClass   = user32.NewProc("RegisterClassExW")
	procCreateWindowEx  = user32.NewProc("CreateWindowExW")
	procDefWindowProc   = user32.NewProc("DefWindowProcW")
	procDestroyWindow   = user32.NewProc("DestroyWindow")
	procGetMessage      = user32.NewProc("GetMessageW")
	procIsDialogMessage = user32.NewProc("IsDialogMessageW")
	procTranslateMsg    = user32.NewProc("TranslateMessage")
	procDispatchMsg     = user32.NewProc("DispatchMessageW")
	procPostQuit        = user32.NewProc("PostQuitMessage")
	procPostMessage     = user32.NewProc("PostMessageW")
	procShowWindow      = user32.NewProc("ShowWindow")
	procSetForeground   = user32.NewProc("SetForegroundWindow")
	procSetFocus        = user32.NewProc("SetFocus")
	procGetTextLength   = user32.NewProc("GetWindowTextLengthW")
	procGetText         = user32.NewProc("GetWindowTextW")
	procSetText         = user32.NewProc("SetWindowTextW")
	procLoadCursor      = user32.NewProc("LoadCursorW")
	procGetSystemMetric = user32.NewProc("GetSystemMetrics")
	procGetModule       = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW")
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type winMsg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	X, Y    int32
}

// dialogState is the one dialog the process shows.
var dialogState struct {
	mu        sync.Mutex
	hwnd      atomic.Uintptr
	edit      uintptr
	password  []byte
	cancelled bool
	once      sync.Once
	class     *uint16
	err       error
}

func dialogProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmCommand:
		switch wparam & 0xffff {
		case idOK:
			dialogState.password = readEdit(dialogState.edit)
			_, _, _ = procDestroyWindow.Call(hwnd)
			return 0
		case idCancel:
			dialogState.cancelled = true
			_, _, _ = procDestroyWindow.Call(hwnd)
			return 0
		}
	case wmClose:
		dialogState.cancelled = true
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuit.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProc.Call(hwnd, msg, wparam, lparam)
	return r
}

// readEdit returns the text of the edit control as UTF-8 and clears the control.
func readEdit(edit uintptr) []byte {
	n, _, _ := procGetTextLength.Call(edit)
	buf := make([]uint16, n+1)
	_, _, _ = procGetText.Call(edit, uintptr(unsafe.Pointer(&buf[0])), n+1)
	defer clear(buf)
	empty, _ := windows.UTF16PtrFromString("")
	_, _, _ = procSetText.Call(edit, uintptr(unsafe.Pointer(empty)))
	return utf8Of(buf[:n])
}

func registerDialogClass() error {
	dialogState.once.Do(func() {
		inst, _, _ := procGetModule.Call(0)
		cursor, _, _ := procLoadCursor.Call(0, idcArrow)
		class, _ := windows.UTF16PtrFromString("KeylatchSecurePrompt")
		dialogState.class = class
		wc := wndClassEx{
			WndProc:    syscall.NewCallback(dialogProc),
			Instance:   windows.Handle(inst),
			Cursor:     windows.Handle(cursor),
			Background: colorWindow + 1,
			ClassName:  class,
		}
		wc.Size = uint32(unsafe.Sizeof(wc))
		if r, _, err := procRegisterClass.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			dialogState.err = fmt.Errorf("register the dialog class: %w", err)
		}
	})
	return dialogState.err
}

func child(class, text string, style uint32, x, y, w, h int, parent, id uintptr) uintptr {
	c, _ := windows.UTF16PtrFromString(class)
	t, _ := windows.UTF16PtrFromString(text)
	inst, _, _ := procGetModule.Call(0)
	hwnd, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(t)), uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h), parent, id, inst, 0)
	return hwnd
}

// Prompt implements Prompter.
func (Dialog) Prompt(ctx context.Context, account, text string) ([]byte, error) {
	type result struct {
		pw  []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		pw, err := showDialog(account, text)
		done <- result{pw, err}
	}()
	select {
	case r := <-done:
		return r.pw, r.err
	case <-ctx.Done():
		if h := dialogState.hwnd.Load(); h != 0 {
			_, _, _ = procPostMessage.Call(h, wmClose, 0, 0)
		}
		if r := <-done; r.pw != nil {
			clear(r.pw)
		}
		return nil, ctx.Err()
	}
}

func showDialog(account, text string) ([]byte, error) {
	dialogState.mu.Lock()
	defer dialogState.mu.Unlock()
	if err := registerDialogClass(); err != nil {
		return nil, err
	}
	dialogState.password, dialogState.cancelled = nil, false

	sw, _, _ := procGetSystemMetric.Call(smCxScreen)
	sh, _, _ := procGetSystemMetric.Call(smCyScreen)
	title, _ := windows.UTF16PtrFromString("keylatch")
	inst, _, _ := procGetModule.Call(0)
	hwnd, _, err := procCreateWindowEx.Call(wsExTopmost, uintptr(unsafe.Pointer(dialogState.class)), uintptr(unsafe.Pointer(title)),
		wsPopup|wsCaption|wsSysMenu|wsVisible,
		(sw-dialogWidth)/2, (sh-dialogHeight)/2, dialogWidth, dialogHeight, 0, 0, inst, 0)
	if hwnd == 0 {
		return nil, fmt.Errorf("create the dialog: %w", err)
	}
	dialogState.hwnd.Store(hwnd)
	defer dialogState.hwnd.Store(0)

	child("STATIC", text, wsChild|wsVisible, 14, 12, dialogWidth-44, 70, hwnd, 0)
	child("STATIC", "Password for "+account+":", wsChild|wsVisible, 14, 88, dialogWidth-44, 18, hwnd, 0)
	dialogState.edit = child("EDIT", "", wsChild|wsVisible|wsBorder|wsTabStop|esPassword|esAutoHScrl, 14, 110, dialogWidth-44, 24, hwnd, idEdit)
	child("BUTTON", "OK", wsChild|wsVisible|wsTabStop|bsDefPush, dialogWidth-200, 144, 80, 26, hwnd, idOK)
	child("BUTTON", "Cancel", wsChild|wsVisible|wsTabStop, dialogWidth-110, 144, 80, 26, hwnd, idCancel)

	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procSetForeground.Call(hwnd)
	_, _, _ = procSetFocus.Call(dialogState.edit)

	var m winMsg
	for {
		r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if handled, _, _ := procIsDialogMessage.Call(hwnd, uintptr(unsafe.Pointer(&m))); handled != 0 {
			continue
		}
		_, _, _ = procTranslateMsg.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMsg.Call(uintptr(unsafe.Pointer(&m)))
	}
	if dialogState.cancelled || len(dialogState.password) == 0 {
		clear(dialogState.password)
		return nil, ErrCancelled
	}
	pw := dialogState.password
	dialogState.password = nil
	return pw, nil
}
