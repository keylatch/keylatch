// Package winpeer identifies a Windows process by pid: the account SID of its
// token, its creation time, its image and its parent. The open handle pins the
// process, so a reused pid cannot pass for it. It is shared by the broker and
// by the in-user control server; off Windows the package is empty.
package winpeer
