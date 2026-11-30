package cli_test

// bw_session_cmds_test.go — CLI-level coverage for `bw lock` / `bw
// status` (the parts of the session-orchestration surface that don't
// require a real terminal / master-password prompt; `bw unlock`'s capture
// + cache + injection + expiry + invalidate logic is covered at the
// backend level in internal/backend/bw, since promptHidden reads
// os.Stdin.Fd() directly and can't be driven from an in-process test
// without a real pty).

import ()
