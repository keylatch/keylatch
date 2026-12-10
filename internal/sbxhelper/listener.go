package sbxhelper

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
)

// listenerUIDs returns the users that own a listening socket on the address,
// or nil when it cannot tell (a system without /proc/net, or no such socket).
// Replaced in tests.
var listenerUIDs = osListenerUIDs

// parseListeners reads the text of /proc/net/tcp or /proc/net/tcp6 and returns
// the owners of the sockets that listen on port at ip, or on every address.
// The addresses there are written in the machine's byte order, which is
// little-endian wherever this runs.
func parseListeners(data string, ip net.IP, port int) []int {
	var uids []int
	for _, line := range strings.Split(data, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[3] != "0A" {
			continue
		}
		host, p, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		if n, err := strconv.ParseUint(p, 16, 16); err != nil || int(n) != port {
			continue
		}
		b, err := hex.DecodeString(host)
		if err != nil || (len(b) != 4 && len(b) != 16) {
			continue
		}
		for i := 0; i+4 <= len(b); i += 4 {
			binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
		}
		if a := net.IP(b); !a.IsUnspecified() && !a.Equal(ip) {
			continue
		}
		if uid, err := strconv.Atoi(f[7]); err == nil {
			uids = append(uids, uid)
		}
	}
	return uids
}
