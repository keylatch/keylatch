//go:build !windows

package control

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/version"
)

// setVersions sets the version the CLI reports and the one the server answers
// with. Both are process-wide, so a test sets them before it starts a server.
func setVersions(t *testing.T, cli, server string) {
	t.Helper()
	oldCLI, oldServer := version.Version, productVersion
	version.Version, productVersion = cli, func() string { return server }
	t.Cleanup(func() { version.Version, productVersion = oldCLI, oldServer })
}

func TestCLIAgainstDaemonOfAnotherMinor(t *testing.T) {
	for name, tc := range map[string]struct{ server, cli, want string }{
		"old daemon, new CLI": {"0.1.2", "0.2.0", "keylatchd is 0.1.2 and this CLI is 0.2.0: restart keylatchd"},
		"new daemon, old CLI": {"0.3.0", "0.2.0", "keylatchd is 0.3.0 and this CLI is 0.2.0: upgrade the CLI"},
	} {
		t.Run(name, func(t *testing.T) {
			setVersions(t, tc.cli, tc.server)
			_, vars := startDaemon(t, "")
			c, err := NewClient(lookupOf(vars))
			require.NoError(t, err)

			resp, err := c.RunSession(RunRequest{Connection: "x", Command: []string{"true"}})
			var skew *brokerapi.SkewError
			require.ErrorAs(t, err, &skew)
			assert.Contains(t, err.Error(), tc.want)
			assert.Equal(t, CodeVersionSkew, resp.Code)
			assert.Equal(t, tc.server, resp.Skew.ServerVersion)
			assert.Equal(t, tc.cli, resp.Skew.ClientVersion)
			assert.Equal(t, brokerapi.ProtocolVersion, resp.Skew.ServerProto)
			assert.Equal(t, brokerapi.ProtocolVersion, resp.Skew.ClientProto)
			assert.Contains(t, resp.Error, tc.want, "a client that only prints the reply still gets the sentence")
		})
	}
}

func TestExecStreamUnderSkew(t *testing.T) {
	setVersions(t, "0.2.0", "0.1.2")
	_, vars := startDaemon(t, "")
	c, err := NewClient(lookupOf(vars))
	require.NoError(t, err)
	_, err = c.Exec(nil, "doctor", nil)
	var skew *brokerapi.SkewError
	require.ErrorAs(t, err, &skew)
	assert.Contains(t, err.Error(), "keylatchd is 0.1.2 and this CLI is 0.2.0")
}

func TestCLIAgainstDaemonOfTheSameMinor(t *testing.T) {
	setVersions(t, "0.1.2", "0.1.7")
	_, vars := startDaemon(t, "")
	c, err := NewClient(lookupOf(vars))
	require.NoError(t, err)
	resp, err := c.RunSession(RunRequest{Connection: "x", Command: []string{"true"}})
	require.NoError(t, err)
	assert.NotEqual(t, CodeVersionSkew, resp.Code)
	assert.Equal(t, "0.1.7", resp.ServerVersion)
	assert.Equal(t, brokerapi.ProtocolVersion, resp.ServerProto)
}

func TestDevBuildsAreServed(t *testing.T) {
	setVersions(t, "0.0.0-devbuild", "0.1.7")
	_, vars := startDaemon(t, "")
	c, err := NewClient(lookupOf(vars))
	require.NoError(t, err)
	resp, err := c.RunSession(RunRequest{Connection: "x", Command: []string{"true"}})
	require.NoError(t, err)
	assert.NotEqual(t, CodeVersionSkew, resp.Code)
}

func TestUnversionedRequests(t *testing.T) {
	const frame = `{"op":"run_session","run":{"connection":"x","command":["true"]}}`
	t.Run("release server answers skew with the full sentence", func(t *testing.T) {
		setVersions(t, "0.1.2", "0.1.2")
		d, _ := startDaemon(t, "")
		got := rawRequest(t, d.socket, frame)
		assert.Equal(t, CodeVersionSkew, got.Code)
		assert.Contains(t, got.Error, "keylatchd is 0.1.2 and this CLI is older and does not report its version: upgrade keylatch")
		assert.Empty(t, got.Skew.ClientVersion)
	})
	t.Run("no client version is unversioned", func(t *testing.T) {
		setVersions(t, "0.1.2", "0.1.2")
		d, _ := startDaemon(t, "")
		got := rawRequest(t, d.socket, `{"op":"run_session","proto":1}`)
		assert.Equal(t, CodeVersionSkew, got.Code)
	})
	t.Run("dev server serves them", func(t *testing.T) {
		setVersions(t, "0.1.2", "0.0.0-devbuild")
		d, _ := startDaemon(t, "")
		got := rawRequest(t, d.socket, frame)
		assert.NotEqual(t, CodeVersionSkew, got.Code)
	})
}

func TestServerRefusesWhatItCannotCompare(t *testing.T) {
	setVersions(t, "0.1.2", "0.1.2")
	d, _ := startDaemon(t, "")
	for name, frame := range map[string]string{
		"another protocol": `{"op":"run_session","proto":99,"client_version":"0.1.2"}`,
		"junk version":     `{"op":"run_session","proto":1,"client_version":"zzz"}`,
	} {
		got := rawRequest(t, d.socket, frame)
		assert.Equal(t, CodeVersionSkew, got.Code, name)
	}
}

// countingExtension records the requests that reach it.
type countingExtension struct{ calls atomic.Int32 }

func (e *countingExtension) Handle(_ context.Context, conn Conn, _ Peer, _ callerkind.Result, _ []byte) bool {
	e.calls.Add(1)
	_ = writeFrame(conn, Response{OK: true})
	return true
}

func TestSkewedRequestNeverReachesTheExtension(t *testing.T) {
	setVersions(t, "0.2.0", "0.1.2")
	ext := &countingExtension{}
	d, _ := startDaemonWith(t, "", "", func(c *Config) { c.Extension = ext })

	got := rawRequest(t, d.socket, `{"op":"broker.status","proto":1,"client_version":"0.2.0"}`)
	assert.Equal(t, CodeVersionSkew, got.Code)
	assert.Contains(t, got.Error, "the system broker is 0.1.2 and this CLI is 0.2.0: upgrade the broker with")
	assert.Zero(t, ext.calls.Load(), "a refused client's request is not handed to the broker")

	got = rawRequest(t, d.socket, `{"op":"broker.status","proto":1,"client_version":"0.1.9"}`)
	assert.True(t, got.OK)
	assert.Equal(t, int32(1), ext.calls.Load())

	got = rawRequest(t, d.socket, `{"op":"broker.status","proto":1,"client_version":"0.3.0"}`)
	assert.Equal(t, CodeVersionSkew, got.Code)
	got = rawRequest(t, d.socket, `{"op":"broker.status"}`)
	assert.Equal(t, CodeVersionSkew, got.Code)
	assert.Equal(t, int32(1), ext.calls.Load())
}

// fakeDaemon answers every request with a reply that names no server, as a
// daemon that predates versioning does, and ignores the fields it does not know.
func fakeDaemon(t *testing.T) *Client {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "old.sock")
	ln, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = bufio.NewReader(conn).ReadBytes('\n')
				_, _ = conn.Write([]byte("{\"ok\":true}\n"))
			}()
		}
	}()
	return &Client{socket: socket}
}

func TestReleaseCLIDetectsADaemonThatPredatesVersioning(t *testing.T) {
	setVersions(t, "0.2.0", "unused")
	c := fakeDaemon(t)
	err := c.EndSession("p")
	var skew *brokerapi.SkewError
	require.True(t, errors.As(err, &skew), "got %v", err)
	assert.Contains(t, err.Error(), "keylatchd is unknown and this CLI is 0.2.0: restart keylatchd")

	_, err = c.Exec(nil, "doctor", nil)
	require.ErrorAs(t, err, &skew)
}

func TestDevCLIDoesNotFlagADaemonThatPredatesVersioning(t *testing.T) {
	setVersions(t, "0.0.0-devbuild", "unused")
	c := fakeDaemon(t)
	_, err := c.RunSession(RunRequest{Connection: "x", Command: []string{"true"}})
	require.NoError(t, err)
}

func TestBrokerSkewSentenceBothWays(t *testing.T) {
	setVersions(t, "0.2.0", "0.1.2")
	resp, bad := versionCheck(Request{Op: OpExec, Proto: brokerapi.ProtocolVersion, ClientVersion: "0.2.0"}, true)
	require.True(t, bad)
	assert.Contains(t, resp.Error, "the system broker is 0.1.2 and this CLI is 0.2.0: upgrade the broker with")

	setVersions(t, "0.2.0", "0.3.1")
	resp, bad = versionCheck(Request{Op: OpExec, Proto: brokerapi.ProtocolVersion, ClientVersion: "0.2.0"}, true)
	require.True(t, bad)
	assert.Contains(t, resp.Error, "the system broker is 0.3.1 and this CLI is 0.2.0: upgrade the CLI")
}

func TestClientMapsAnOlderServerRefusingTheVersionField(t *testing.T) {
	setVersions(t, "0.2.0", "unused")
	c := &Client{broker: true}
	err := c.skewErr(CodeBadRequest, `brokerapi: bad request: json: unknown field "proto"`, nil)
	var skew *brokerapi.SkewError
	require.True(t, errors.As(err, &skew))
	assert.Equal(t, brokerapi.TargetBroker, skew.Target)
	assert.Contains(t, err.Error(), "the system broker is unknown and this CLI is 0.2.0")
	require.NoError(t, c.skewErr(CodeBadRequest, "malformed proof", nil))
	require.NoError(t, c.skewErr(CodeRefused, "no", nil))
}

func rawRequest(t *testing.T, socket, frame string) Response {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte(frame + "\n"))
	require.NoError(t, err)
	var resp Response
	require.NoError(t, readFrame(bufio.NewReader(conn), &resp, maxResponse))
	return resp
}

func TestContainedRunAgainstDaemonOfAnotherMinor(t *testing.T) {
	setVersions(t, "0.2.0", "0.1.2")
	_, vars := startDaemon(t, "")
	c, err := NewClient(lookupOf(vars))
	require.NoError(t, err)
	var out, errOut bytes.Buffer
	code := runContained(context.Background(), c, lookupOf(vars), runArgs{connection: "x", command: []string{"true"}},
		IO{In: strings.NewReader(""), Out: &out, ErrOut: &errOut})
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Contains(t, errOut.String(), "keylatch run: keylatchd is 0.1.2 and this CLI is 0.2.0: restart keylatchd")
	assert.Empty(t, out.String())
}

func TestContainedRunAgainstADaemonThatPredatesVersioning(t *testing.T) {
	setVersions(t, "0.2.0", "unused")
	c := fakeDaemon(t)
	var out, errOut bytes.Buffer
	code := runContained(context.Background(), c, lookupOf(nil), runArgs{connection: "x", command: []string{"true"}},
		IO{In: strings.NewReader(""), Out: &out, ErrOut: &errOut})
	assert.Equal(t, exitcode.OperationFailed, code)
	assert.Contains(t, errOut.String(), "keylatchd is unknown and this CLI is 0.2.0: restart keylatchd")
}
