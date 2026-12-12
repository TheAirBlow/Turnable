// Package turn dials peers through TURN relays.
package turn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pionlog "github.com/pion/logging"
	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/flags"
	"github.com/theairblow/turnable/pkg/peer"
)

// init registers the link_mtu flag
func init() {
	flags.Register(flags.Def{
		Key:         "link_mtu",
		Kind:        flags.KindInt,
		Default:     "1500",
		Description: "MTU of the network path to TURN servers and gateways",
	})
}

// Per-packet overhead of the layers under a peer
const (
	IPv4UDPOverhead = 20 + 8 // IPv4 and UDP headers
	IPv6UDPOverhead = 40 + 8 // IPv6 and UDP headers
	TURNOverhead    = 36     // Send indication, the worst case before a channel is bound
)

// ErrRejected indicates a TURN server rejected a request, so its credentials must be replaced
var ErrRejected = errors.New("turn server rejected request")

// Info describes a TURN server and its credentials
type Info struct {
	Address  string // TURN server address
	Username string // TURN username
	Password string // TURN password
}

// LinkMTU returns the configured MTU of the underlying network path
func LinkMTU() int {
	if n := flags.Int("link_mtu"); n > 0 {
		return n
	}
	return 1500
}

// PeerMTU returns the payload a peer may carry over a link of the given MTU
func PeerMTU(linkMTU int, ipv6, viaTURN bool) int {
	n := linkMTU - IPv4UDPOverhead
	if ipv6 {
		n = linkMTU - IPv6UDPOverhead
	}
	if viaTURN {
		n -= TURNOverhead
	}
	return n
}

// Dial allocates a relay on a TURN server and returns a peer sending through it to dest
func Dial(ctx context.Context, info Info, dest string, limits peer.Limits, log *slog.Logger) (peer.Peer, error) {
	if log == nil {
		log = slog.Default()
	}
	udpDest, err := common.ResolveUDPAddr(dest)
	if err != nil {
		return nil, fmt.Errorf("invalid destination %q: %w", dest, err)
	}

	type result struct {
		conn net.PacketConn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := openRelay(info, udpDest, log)
		ch <- result{conn, err}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		ipv6 := udpDest.IP.To4() == nil
		return peer.NewPacketPeer(r.conn, udpDest, PeerMTU(LinkMTU(), ipv6, true), limits), nil
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// DialDirect returns a peer sending plain UDP to dest, bypassing TURN
func DialDirect(dest string, limits peer.Limits) (peer.Peer, error) {
	udpDest, err := common.ResolveUDPAddr(dest)
	if err != nil {
		return nil, fmt.Errorf("invalid destination %q: %w", dest, err)
	}
	network := "udp4"
	if udpDest.IP.To4() == nil {
		network = "udp6"
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, fmt.Errorf("open udp socket: %w", err)
	}
	return peer.NewPacketPeer(conn, udpDest, PeerMTU(LinkMTU(), network == "udp6", false), limits), nil
}

// openRelay allocates a TURN relay socket permitted to reach dest
func openRelay(relay Info, dest *net.UDPAddr, log *slog.Logger) (net.PacketConn, error) {
	if relay.Address == "" || relay.Username == "" || relay.Password == "" {
		return nil, errors.New("turn requires an address, username and password")
	}

	turnAddr := relay.Address
	if host, portStr, err := net.SplitHostPort(relay.Address); err == nil && net.ParseIP(host) == nil {
		if ips, err := common.Lookup(host); err == nil && len(ips) > 0 {
			turnAddr = net.JoinHostPort(ips[0].String(), portStr)
		}
	}

	network := "udp4"
	if dest.IP != nil && dest.IP.To4() == nil {
		network = "udp6"
	}

	underlay, err := net.ListenPacket(network, "")
	if err != nil {
		return nil, fmt.Errorf("failed to open local udp socket for turn: %w", err)
	}
	log.Debug("turn base socket opened", "network", network, "local", underlay.LocalAddr().String(), "turn_server", turnAddr)

	infoLevel := slog.LevelInfo
	var connRef atomic.Pointer[relayConn]
	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: turnAddr,
		TURNServerAddr: turnAddr,
		Username:       relay.Username,
		Password:       relay.Password,
		Conn:           underlay,
		LoggerFactory: &loggerFactory{log: log, level: &infoLevel, onFail: func() {
			// a failed refresh means the allocation is gone, so close the peer to get it replaced
			if c := connRef.Load(); c != nil {
				_ = c.Close()
			}
		}},
	})
	if err != nil {
		_ = underlay.Close()
		return nil, classify(fmt.Errorf("failed to create turn client: %w", err))
	}

	if err := client.Listen(); err != nil {
		client.Close()
		_ = underlay.Close()
		return nil, classify(fmt.Errorf("failed to start turn client listener: %w", err))
	}

	allocation, err := client.Allocate()
	if err != nil {
		client.Close()
		_ = underlay.Close()
		return nil, classify(fmt.Errorf("failed to allocate turn relay: %w", err))
	}

	if err := client.CreatePermission(dest); err != nil {
		_ = allocation.Close()
		client.Close()
		_ = underlay.Close()
		return nil, classify(fmt.Errorf("failed to create turn permission for %s: %w", dest.String(), err))
	}

	log.Debug("turn relay ready", "gateway", dest.String(), "turn_server", relay.Address)
	conn := &relayConn{PacketConn: allocation, underlay: underlay, client: client}
	connRef.Store(conn)
	return conn, nil
}

// classify marks TURN server error responses with ErrRejected
func classify(err error) error {
	var turnErr *stun.TurnError
	if errors.As(err, &turnErr) || strings.Contains(err.Error(), "Allocation Quota Reached") || strings.Contains(err.Error(), "Unauthorized") {
		return fmt.Errorf("%w: %w", ErrRejected, err)
	}
	return err
}

// relayConn wraps a TURN allocation and closes the TURN client and raw underlay on Close
type relayConn struct {
	net.PacketConn                // TURN relay conn
	underlay       net.PacketConn // local socket the TURN client runs on
	client         *turn.Client   // TURN client
	closeOnce      sync.Once      // guards Close
}

// closeGrace keeps the TURN client alive after Close so the deallocation goes through
const closeGrace = 300 * time.Millisecond

// Close deallocates the relay at once, then closes the TURN client and raw underlay after closeGrace
func (c *relayConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.PacketConn.Close() // sends Refresh with lifetime 0
		time.AfterFunc(closeGrace, func() {
			if c.client != nil {
				c.client.Close()
			}
			if c.underlay != nil {
				_ = c.underlay.Close()
			}
		})
	})
	return err
}

// loggerFactory represents a factory of scoped TURN loggers that forwards to slog
type loggerFactory struct {
	log    *slog.Logger // logger
	level  *slog.Level  // minimum level
	onFail func()       // called when a TURN request fails
}

// NewLogger creates a new scoped TURN logger
func (f *loggerFactory) NewLogger(scope string) pionlog.LeveledLogger {
	return &scopedLogger{log: f.log.With("scope", scope), level: f.level, onFail: f.onFail}
}

// scopedLogger represents a scoped TURN logger that forwards to slog
type scopedLogger struct {
	log    *slog.Logger // logger
	level  *slog.Level  // minimum level
	onFail func()       // called when a TURN request fails
}

// emit logs msg at lvl, dropping it if below the configured minimum level
func (l *scopedLogger) emit(lvl slog.Level, msg string) {
	if l.level != nil && lvl < *l.level {
		return
	}
	l.log.Log(nil, lvl, msg)
}

// Trace logs at trace level
func (l *scopedLogger) Trace(msg string) { l.emit(slog.LevelDebug-4, msg) }

// Debug logs at debug level
func (l *scopedLogger) Debug(msg string) { l.emit(slog.LevelDebug, msg) }

// Info logs at info level
func (l *scopedLogger) Info(msg string) { l.emit(slog.LevelInfo, msg) }

// Warn logs at warn level
func (l *scopedLogger) Warn(msg string) { l.emit(slog.LevelWarn, msg) }

// Error logs at error level
func (l *scopedLogger) Error(msg string) { l.emit(slog.LevelError, msg) }

// Tracef logs a formatted message at trace level
func (l *scopedLogger) Tracef(f string, a ...interface{}) {
	l.emit(slog.LevelDebug-4, fmt.Sprintf(f, a...))
}

// Debugf logs a formatted message at debug level
func (l *scopedLogger) Debugf(f string, a ...interface{}) {
	l.emit(slog.LevelDebug, fmt.Sprintf(f, a...))
}

// Infof logs a formatted message at info level
func (l *scopedLogger) Infof(f string, a ...interface{}) {
	l.emit(slog.LevelInfo, fmt.Sprintf(f, a...))
}

// Warnf logs a formatted message at warn level
func (l *scopedLogger) Warnf(f string, a ...interface{}) {
	l.emit(slog.LevelWarn, fmt.Sprintf(f, a...))
	if l.onFail != nil && (strings.HasPrefix(f, "Failed to refresh") || strings.Contains(f, "Unauthorized")) {
		l.onFail()
	}
}

// Errorf logs a formatted message at error level
func (l *scopedLogger) Errorf(f string, a ...interface{}) {
	l.emit(slog.LevelError, fmt.Sprintf(f, a...))
	if l.onFail != nil && (strings.HasPrefix(f, "Fail to refresh") || strings.Contains(f, "Unauthorized")) {
		l.onFail()
	}
}
