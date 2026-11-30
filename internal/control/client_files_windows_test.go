//go:build windows

package control

import (
	"bufio"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

func TestCallWithFilesOffersThisProcessAndItsHandles(t *testing.T) {
	ln, name := testPipe(t)
	f, err := os.CreateTemp(t.TempDir(), "h")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type seen struct {
		offer brokerapi.HandleOffer
		err   error
	}
	got := make(chan seen, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- seen{err: err}
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		var req brokerapi.Request
		if err := readFrame(r, &req, maxFrame); err != nil {
			got <- seen{err: err}
			return
		}
		_ = writeFrame(c, brokerapi.Response{OK: true, Code: brokerapi.CodeSendFiles})
		var o brokerapi.HandleOffer
		err = readFrame(r, &o, maxFrame)
		_ = writeFrame(c, brokerapi.Response{OK: true})
		got <- seen{offer: o, err: err}
	}()
	c := &Client{socket: name}
	resp, err := c.CallWithFiles(brokerapi.Request{Op: brokerapi.OpSecretList}, []*os.File{f})
	if err != nil || !resp.OK {
		t.Fatalf("CallWithFiles = %+v %v", resp, err)
	}
	s := <-got
	if s.err != nil {
		t.Fatal(s.err)
	}
	if s.offer.PID != uint32(os.Getpid()) || len(s.offer.Handles) != 1 || s.offer.Handles[0] != uint64(f.Fd()) {
		t.Fatalf("offer = %+v, want this process and the file's handle", s.offer)
	}
}

func TestAllowBrokerToDuplicateAddsOneEntry(t *testing.T) {
	const account = "S-1-5-19"
	if err := allowBrokerToDuplicate(account); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.String() == account && ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE {
			found = true
			const want = windows.PROCESS_DUP_HANDLE | windows.PROCESS_QUERY_LIMITED_INFORMATION
			if ace.Mask&^want != 0 || ace.Mask&windows.PROCESS_DUP_HANDLE == 0 {
				t.Fatalf("the entry grants %#x, want only %#x", ace.Mask, want)
			}
		}
	}
	if !found {
		t.Fatal("no entry for the broker account on this process")
	}
}
