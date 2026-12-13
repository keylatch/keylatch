package sbxhelper

import (
	"net"
	"os"
	"strconv"
)

func osListenerUIDs(host, port string) []int {
	ip, p := net.ParseIP(host), 0
	if n, err := strconv.Atoi(port); err == nil {
		p = n
	}
	if ip == nil || p == 0 {
		return nil
	}
	var uids []int
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if data, err := os.ReadFile(f); err == nil {
			uids = append(uids, parseListeners(string(data), ip, p)...)
		}
	}
	return uids
}
