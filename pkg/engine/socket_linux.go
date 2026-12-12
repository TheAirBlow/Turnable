//go:build linux

package engine

import (
	"net"

	"golang.org/x/sys/unix"
)

// setNotSentLowat caps the unsent bytes the kernel keeps queued before reporting a TCP socket writable
func setNotSentLowat(conn *net.TCPConn, bytes int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, bytes)
	}); err != nil {
		return err
	}
	return serr
}
