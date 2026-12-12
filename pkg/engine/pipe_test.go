package engine

import (
	"io"
	"net"
	"testing"
	"time"
)

// tcpPair returns both ends of a loopback TCP connection
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()

	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return a.(*net.TCPConn), (<-accepted).(*net.TCPConn)
}

// TestPipeKeepsReplyAfterHalfClose checks that a peer that finished sending still gets the answer
func TestPipeKeepsReplyAfterHalfClose(t *testing.T) {
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a1.Close()
	defer b2.Close()

	go pipeStreams(a2, b1)

	_ = a1.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b2.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := a1.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := a1.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(b2)
	if err != nil || string(got) != "request" {
		t.Fatalf("request = %q, %v", got, err)
	}

	if _, err := b2.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	_ = b2.CloseWrite()

	got, err = io.ReadAll(a1)
	if err != nil || string(got) != "reply" {
		t.Fatalf("reply = %q, %v", got, err)
	}
}
