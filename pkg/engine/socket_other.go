//go:build !linux

package engine

import "net"

// setNotSentLowat is a no-op outside Linux
func setNotSentLowat(*net.TCPConn, int) error { return nil }
