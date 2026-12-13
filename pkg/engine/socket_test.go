package engine

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/config/providers"
)

func TestSocketConnectHostname(t *testing.T) {
	tcpEcho, udpEcho := echoServers(t)
	_, tcpPort, err := net.SplitHostPort(tcpEcho)
	if err != nil {
		t.Fatal(err)
	}
	_, udpPort, err := net.SplitHostPort(udpEcho)
	if err != nil {
		t.Fatal(err)
	}

	var handler SocketHandler
	handler.SetLogger(nil)

	for _, tc := range []struct {
		socket string
		port   string
	}{
		{"tcp", tcpPort},
		{"udp", udpPort},
	} {
		t.Run(tc.socket, func(t *testing.T) {
			route := &providers.Route{
				ID:     tc.socket,
				Target: net.JoinHostPort("localhost", tc.port),
				Socket: tc.socket,
			}
			if err := route.Validate(); err != nil {
				t.Fatalf("route validation failed: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := handler.Connect(ctx, route)
			if err != nil {
				t.Fatalf("connect failed: %v", err)
			}
			defer conn.Close()

			want := []byte("hello-hostname")
			if _, err := conn.Write(want); err != nil {
				t.Fatalf("write failed: %v", err)
			}

			buf := make([]byte, len(want))
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read failed: %v", err)
			}
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("got %q, want %q", buf[:n], want)
			}
		})
	}
}
