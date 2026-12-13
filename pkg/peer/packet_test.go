//go:build linux

package peer

import (
	"net"
	"testing"
	"time"
)

func TestUDPHubPreservesDestinationIP(t *testing.T) {
	cases := []struct {
		name       string
		listenAddr string
		targetIP   string
		clientBind string
	}{
		{
			name:       "ipv4 wildcard replies from secondary loopback IP",
			listenAddr: "0.0.0.0:0",
			targetIP:   "127.0.0.2",
			clientBind: "127.0.0.1:0",
		},
		{
			name:       "dual-stack wildcard replies from secondary loopback IP",
			listenAddr: ":0",
			targetIP:   "127.0.0.2",
			clientBind: "127.0.0.1:0",
		},
		{
			name:       "dual-stack wildcard replies over ipv6",
			listenAddr: ":0",
			targetIP:   "::1",
			clientBind: "[::1]:0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srvConn, err := net.ListenPacket("udp", tc.listenAddr)
			if err != nil {
				t.Fatalf("listen %s: %v", tc.listenAddr, err)
			}
			hub := NewUDPHub(srvConn, 1200)
			defer func() { _ = hub.Close() }()

			srvPort := srvConn.LocalAddr().(*net.UDPAddr).Port
			target := &net.UDPAddr{IP: net.ParseIP(tc.targetIP), Port: srvPort}

			cliConn, err := net.ListenPacket("udp", tc.clientBind)
			if err != nil {
				t.Fatalf("client listen %s: %v", tc.clientBind, err)
			}
			defer func() { _ = cliConn.Close() }()

			if _, err := cliConn.WriteTo([]byte("ping"), target); err != nil {
				t.Fatalf("client write to %s: %v", target, err)
			}

			var p Peer
			select {
			case p = <-hub.Accept():
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for peer")
			}

			buf := make([]byte, 64)
			n, err := p.ReadPacket(buf)
			if err != nil {
				t.Fatalf("peer read: %v", err)
			}
			if string(buf[:n]) != "ping" {
				t.Fatalf("got %q, want %q", buf[:n], "ping")
			}

			if _, err := p.WritePacket([]byte("pong")); err != nil {
				t.Fatalf("peer write: %v", err)
			}

			_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, from, err := cliConn.ReadFrom(buf)
			if err != nil {
				t.Fatalf("client read: %v", err)
			}
			if string(buf[:n]) != "pong" {
				t.Fatalf("got %q, want %q", buf[:n], "pong")
			}

			fromUDP := from.(*net.UDPAddr)
			if !fromUDP.IP.Equal(target.IP) {
				t.Fatalf("reply source IP = %s, want %s", fromUDP.IP, target.IP)
			}
		})
	}
}
