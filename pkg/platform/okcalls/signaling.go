package okcalls

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/theairblow/turnable/pkg/common"
)

// Signaling timings
const (
	commandTimeout = 15 * time.Second  // wait for the answer to a command
	activityLimit  = 150 * time.Second // silence after which the connection is considered dead
)

// message is one decoded frame of the signaling protocol
type message struct {
	Type         string          `json:"type"`         // notification, response or error
	Notification string          `json:"notification"` // Notification name
	Response     string          `json:"response"`     // Name of the command answered
	Sequence     int             `json:"sequence"`     // Sequence number of the command answered
	Error        string          `json:"error"`        // Error reported for a command
	Raw          json.RawMessage `json:"-"`            // The whole frame
}

// signaling is the command and notification channel to a call's signaling server
type signaling struct {
	conn *websocket.Conn
	log  logger

	wmu sync.Mutex // serializes writes and sequence numbers
	seq int

	pmu     sync.Mutex
	pending map[int]chan message

	notifications chan message
	done          chan struct{}
	err           error
}

// logger is the part of slog the signaling needs
type logger interface {
	Debug(msg string, args ...any)
	Warn(msg string, args ...any)
}

// dialSignaling opens the websocket to a call's signaling server
func dialSignaling(ctx context.Context, url string, header http.Header, log logger) (*signaling, error) {
	dialer := &websocket.Dialer{
		Proxy:            common.HTTPProxy,
		NetDialContext:   common.ResolverDialContext(),
		TLSClientConfig:  common.ProxyTLSConfig(),
		HandshakeTimeout: 30 * time.Second,
		WriteBufferSize:  1 << 18, // the server rejects fragmented messages, so every command must fit one frame
	}
	conn, _, err := dialer.DialContext(ctx, url, header)
	if err != nil {
		return nil, err
	}

	s := &signaling{
		conn:          conn,
		log:           log,
		seq:           1,
		pending:       map[int]chan message{},
		notifications: make(chan message, 128),
		done:          make(chan struct{}),
	}
	go s.read()
	return s, nil
}

// read dispatches frames until the connection dies
func (s *signaling) read() {
	defer close(s.notifications)
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(activityLimit))
		kind, data, err := s.conn.ReadMessage()
		if err != nil {
			s.fail(err)
			return
		}
		if kind != websocket.TextMessage {
			continue
		}
		if string(data) == "ping" {
			_ = s.write([]byte("pong"))
			continue
		}
		if string(data) == "pong" {
			continue
		}

		var msg message
		if err := json.Unmarshal(data, &msg); err != nil {
			s.log.Debug("okcalls undecodable frame", "error", err)
			continue
		}
		msg.Raw = data
		if msg.Type != "notification" {
			s.log.Debug("okcalls frame", "frame", string(data[:min(len(data), 300)]))
		}

		switch msg.Type {
		case "response", "error":
			s.pmu.Lock()
			ch := s.pending[msg.Sequence]
			delete(s.pending, msg.Sequence)
			s.pmu.Unlock()
			if ch != nil {
				ch <- msg
			}
		case "notification":
			select {
			case s.notifications <- msg:
			default:
				s.log.Warn("okcalls notification dropped", "notification", msg.Notification)
			}
		}
	}
}

// fail records why the connection ended and wakes everyone waiting
func (s *signaling) fail(err error) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	select {
	case <-s.done:
		return
	default:
	}
	s.err = err
	close(s.done)
	_ = s.conn.Close()
}

// write sends one text frame
func (s *signaling) write(data []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return s.conn.WriteMessage(websocket.TextMessage, data)
}

// command sends a command and waits for its answer
func (s *signaling) command(ctx context.Context, name string, fields map[string]any) (message, error) {
	s.wmu.Lock()
	seq := s.seq
	s.seq++
	s.wmu.Unlock()

	frame, err := encodeCommand(name, seq, fields)
	if err != nil {
		return message{}, err
	}
	ch := make(chan message, 1)
	s.pmu.Lock()
	s.pending[seq] = ch
	s.pmu.Unlock()
	defer func() {
		s.pmu.Lock()
		delete(s.pending, seq)
		s.pmu.Unlock()
	}()

	s.log.Debug("okcalls command", "command", name, "sequence", seq)
	if err := s.write(frame); err != nil {
		return message{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	select {
	case msg := <-ch:
		if msg.Type == "error" {
			return msg, fmt.Errorf("%s rejected: %s", name, msg.Error)
		}
		return msg, nil
	case <-s.done:
		return message{}, s.cause()
	case <-ctx.Done():
		return message{}, fmt.Errorf("%s: %w", name, ctx.Err())
	}
}

// cause returns why the connection ended
func (s *signaling) cause() error {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.err == nil {
		return errors.New("signaling closed")
	}
	return s.err
}

// close ends the connection
func (s *signaling) close() {
	s.fail(errors.New("signaling closed"))
}

// encodeCommand builds the frame of a command, the command name and sequence come first
func encodeCommand(name string, seq int, fields map[string]any) ([]byte, error) {
	var out bytes.Buffer
	nameJSON, err := json.Marshal(name)
	if err != nil {
		return nil, err
	}
	out.WriteString(`{"command":`)
	out.Write(nameJSON)
	out.WriteString(`,"sequence":`)
	out.WriteString(strconv.Itoa(seq))

	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		keyJSON, _ := json.Marshal(key)
		valueJSON, err := json.Marshal(fields[key])
		if err != nil {
			return nil, err
		}
		out.WriteByte(',')
		out.Write(keyJSON)
		out.WriteByte(':')
		out.Write(valueJSON)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}
