//go:build linux

package peer

import (
	"encoding/binary"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// pktInfo identifies the local address a packet arrived on
type pktInfo struct {
	ip      netip.Addr
	ifindex uint32
}

// enablePktInfo requests IP_PKTINFO and IPV6_RECVPKTINFO control messages on conn
func enablePktInfo(conn *net.UDPConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var err4, err6 error
	if err := raw.Control(func(fd uintptr) {
		err4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		err6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	}); err != nil {
		return false
	}
	return err4 == nil || err6 == nil
}

// parsePktInfo extracts the destination IP from received socket control messages
func parsePktInfo(oob []byte) (pktInfo, bool) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return pktInfo{}, false
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= 12:
			ip := netip.AddrFrom4([4]byte(m.Data[8:12]))
			if ip.IsValid() && !ip.IsUnspecified() {
				return pktInfo{ip: ip}, true
			}
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= 20:
			ip := netip.AddrFrom16([16]byte(m.Data[0:16])).Unmap()
			if !ip.IsValid() || ip.IsUnspecified() {
				continue
			}
			var ifindex uint32
			if ip.Is6() && ip.IsLinkLocalUnicast() {
				ifindex = binary.NativeEndian.Uint32(m.Data[16:20])
			}
			return pktInfo{ip: ip, ifindex: ifindex}, true
		}
	}
	return pktInfo{}, false
}

// buildPktInfoOOB encodes a local source IP as a socket control message for sendmsg
func buildPktInfoOOB(info pktInfo) []byte {
	if !info.ip.IsValid() || info.ip.IsUnspecified() {
		return nil
	}
	if info.ip.Is4() {
		return unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: info.ip.As4()})
	}
	return unix.PktInfo6(&unix.Inet6Pktinfo{Addr: info.ip.As16(), Ifindex: info.ifindex})
}
