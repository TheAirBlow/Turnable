//go:build !linux

package peer

import "net"

// pktInfo identifies the local address a packet arrived on
type pktInfo struct{}

// enablePktInfo is a no-op outside Linux
func enablePktInfo(*net.UDPConn) bool { return false }

// parsePktInfo is a no-op outside Linux
func parsePktInfo([]byte) (pktInfo, bool) { return pktInfo{}, false }

// buildPktInfoOOB is a no-op outside Linux
func buildPktInfoOOB(pktInfo) []byte { return nil }
