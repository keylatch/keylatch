//go:build windows

package control

import (
	"bufio"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

// allowBrokerToDuplicate adds one entry to this process's access list that lets
// the account sid open the process to copy handles out of it and to read its
// creation time and account. The broker's service account is not the owner of
// this process, so without the entry its open is refused. The entry grants
// nothing else; the broker still takes only the process that holds its pipe.
func allowBrokerToDuplicate(sid string) error {
	account, err := windows.StringToSid(sid)
	if err != nil {
		return err
	}
	self := windows.CurrentProcess()
	sd, err := windows.GetSecurityInfo(self, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	current, _, err := sd.DACL()
	if err != nil {
		return err
	}
	grant := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.PROCESS_DUP_HANDLE | windows.PROCESS_QUERY_LIMITED_INFORMATION,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(account),
		},
	}}
	merged, err := windows.ACLFromEntries(grant, current)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(self, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, merged, nil)
}

// CallWithFiles sends a broker request that is followed by file handles. The
// daemon answers the request with CodeSendFiles when it accepts it and is ready
// for them; any other first answer, a refusal for instance, is the reply. The
// handles stay in this process: the daemon duplicates them out of it, after
// checking that this process is the one on the other end of the pipe.
func (c *Client) CallWithFiles(req brokerapi.Request, files []*os.File) (brokerapi.Response, error) {
	if req.Signals == nil {
		req.Signals = c.signals
	}
	if req.Ticket == "" {
		req.Ticket = c.ticket
	}
	conn, err := c.dial()
	if err != nil {
		return brokerapi.Response{}, err
	}
	defer func() { _ = conn.Close() }()
	if err := writeFrame(conn, req); err != nil {
		return brokerapi.Response{}, err
	}
	r := bufio.NewReader(conn)
	var resp brokerapi.Response
	if err := readFrame(r, &resp, maxResponse); err != nil {
		return brokerapi.Response{}, err
	}
	if resp.Code != brokerapi.CodeSendFiles {
		return resp, nil
	}
	if c.broker {
		if err := allowBrokerToDuplicate(brokerServiceSID); err != nil {
			return brokerapi.Response{}, fmt.Errorf("control: let the broker take the handles: %w", err)
		}
	}
	offer := brokerapi.HandleOffer{PID: uint32(os.Getpid()), Handles: make([]uint64, len(files))} //nolint:gosec // G115: a PID is non-negative
	for i, f := range files {
		offer.Handles[i] = uint64(f.Fd())
	}
	if err := writeFrame(conn, offer); err != nil {
		return brokerapi.Response{}, err
	}
	if r.Buffered() > 0 {
		return brokerapi.Response{}, errors.New("control: unexpected data before the handles were sent")
	}
	resp = brokerapi.Response{}
	if err := readFrame(r, &resp, maxResponse); err != nil {
		return brokerapi.Response{}, err
	}
	return resp, nil
}
