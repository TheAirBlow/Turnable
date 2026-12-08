package probe

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

// startFakeTURN answers Allocate requests with 401 Unauthorized like a TURN server demanding credentials
func startFakeTURN(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if req.Decode() != nil || req.Type.Method != stun.MethodAllocate {
				continue
			}
			resp, _ := stun.Build(
				stun.NewTransactionIDSetter(req.TransactionID),
				stun.NewType(stun.MethodAllocate, stun.ClassErrorResponse),
				stun.CodeUnauthorized,
			)
			conn.WriteTo(resp.Raw, addr)
		}
	}()

	return strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
}

// startFakeSFU answers only Binding requests carrying a username, like an ICE agent
func startFakeSFU(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if req.Decode() != nil || !req.Contains(stun.AttrUsername) {
				continue
			}
			resp, _ := stun.Build(
				stun.NewTransactionIDSetter(req.TransactionID),
				stun.BindingError,
				stun.CodeUnauthorized,
			)
			conn.WriteTo(resp.Raw, addr)
		}
	}()

	return strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
}

func TestProbeSFU(t *testing.T) {
	port := startFakeSFU(t)
	p := New(time.Second, 4)

	up := p.ProbeURL(context.Background(), "sfu:127.0.0.1:"+port)
	if !up.Reachable || len(up.IPs) != 1 || up.IPs[0].Status != 401 {
		t.Fatalf("expected reachable with status 401, got %+v", up)
	}

	if bad := p.ProbeURL(context.Background(), "sfu:127.0.0.1"); bad.Reachable || bad.Error == "" {
		t.Fatalf("expected a target without a port to be rejected, got %+v", bad)
	}
}

func TestProbeTURN(t *testing.T) {
	port := startFakeTURN(t)
	p := New(time.Second, 4)

	up := p.ProbeURL(context.Background(), "turn:127.0.0.1:"+port)
	if !up.Reachable || len(up.IPs) != 1 || up.IPs[0].Status != 401 {
		t.Fatalf("expected reachable with status 401, got %+v", up)
	}

	closed, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	closedPort := strconv.Itoa(closed.LocalAddr().(*net.UDPAddr).Port)
	closed.Close()
	if down := p.ProbeURL(context.Background(), "turn:127.0.0.1:"+closedPort); down.Reachable {
		t.Fatalf("expected unreachable, got %+v", down)
	}
}
