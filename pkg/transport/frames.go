package transport

import (
	"encoding/binary"
	"errors"
)

// Packet IDs within the transport namespace
const pktData byte = 0x01

// Frame types
const (
	framePing     byte = 0x01 // Ack-eliciting keepalive and RTT probe
	frameAck      byte = 0x02 // Acknowledged packet number ranges
	frameStream   byte = 0x03 // Reliable stream data
	frameDatagram byte = 0x04 // Unreliable, reordered datagram
	frameWindow   byte = 0x05 // Stream receive window update
	frameReset    byte = 0x06 // Stream abort
)

// streamFin marks the last frame of a stream
const streamFin byte = 0x80

// Encoded sizes
const (
	packetHeaderSize   = 4                 // packet number
	streamFrameHeader  = 1 + 4 + 1 + 8 + 2 // type, stream, route, offset, length
	datagramHeaderSize = 1 + 4 + 1 + 4 + 2 // type, stream, route, sequence, length
	windowFrameSize    = 1 + 4 + 8
	resetFrameSize     = 1 + 4
	maxAckRanges       = 64
)

// DatagramOverhead is the number of bytes the transport adds to each tunneled datagram
const DatagramOverhead = packetHeaderSize + datagramHeaderSize

// errMalformed is a frame that cannot be decoded
var errMalformed = errors.New("malformed transport frame")

// ackRange is an inclusive range of packet numbers
type ackRange struct{ lo, hi uint32 }

// frame is one decoded or pending transport frame
type frame struct {
	typ    byte
	stream uint32
	route  byte
	fin    bool
	off    uint64 // stream offset, or the max offset of a window update
	seq    uint32 // datagram sequence
	data   []byte
	ranges []ackRange // highest first
	delay  uint16     // ack delay in units of 8 microseconds
}

// size returns the encoded size of the frame
func (f *frame) size() int {
	switch f.typ {
	case framePing:
		return 1
	case frameAck:
		return 1 + 4 + 2 + 1 + 2 + (len(f.ranges)-1)*4
	case frameStream:
		return streamFrameHeader + len(f.data)
	case frameDatagram:
		return datagramHeaderSize + len(f.data)
	case frameWindow:
		return windowFrameSize
	case frameReset:
		return resetFrameSize
	}
	return 0
}

// retransmittable reports whether the frame must be resent when its packet is lost
func (f *frame) retransmittable() bool {
	return f.typ == frameStream || f.typ == frameWindow || f.typ == frameReset
}

// ackEliciting reports whether the frame makes the receiver acknowledge its packet
func (f *frame) ackEliciting() bool { return f.typ != frameAck }

// appendFrame encodes a frame
func appendFrame(b []byte, f *frame) []byte {
	switch f.typ {
	case framePing:
		b = append(b, framePing)
	case frameAck:
		b = append(b, frameAck)
		b = binary.BigEndian.AppendUint32(b, f.ranges[0].hi)
		b = binary.BigEndian.AppendUint16(b, f.delay)
		b = append(b, byte(len(f.ranges)))
		b = binary.BigEndian.AppendUint16(b, uint16(f.ranges[0].hi-f.ranges[0].lo))
		prev := f.ranges[0].lo
		for _, r := range f.ranges[1:] {
			b = binary.BigEndian.AppendUint16(b, uint16(prev-r.hi-1))
			b = binary.BigEndian.AppendUint16(b, uint16(r.hi-r.lo))
			prev = r.lo
		}
	case frameStream:
		t := frameStream
		if f.fin {
			t |= streamFin
		}
		b = append(b, t)
		b = binary.BigEndian.AppendUint32(b, f.stream)
		b = append(b, f.route)
		b = binary.BigEndian.AppendUint64(b, f.off)
		b = binary.BigEndian.AppendUint16(b, uint16(len(f.data)))
		b = append(b, f.data...)
	case frameDatagram:
		b = append(b, frameDatagram)
		b = binary.BigEndian.AppendUint32(b, f.stream)
		b = append(b, f.route)
		b = binary.BigEndian.AppendUint32(b, f.seq)
		b = binary.BigEndian.AppendUint16(b, uint16(len(f.data)))
		b = append(b, f.data...)
	case frameWindow:
		b = append(b, frameWindow)
		b = binary.BigEndian.AppendUint32(b, f.stream)
		b = binary.BigEndian.AppendUint64(b, f.off)
	case frameReset:
		b = append(b, frameReset)
		b = binary.BigEndian.AppendUint32(b, f.stream)
	}
	return b
}

// parseFrames decodes every frame of a packet body, data slices alias the body
func parseFrames(b []byte) ([]frame, error) {
	var out []frame
	for len(b) > 0 {
		var f frame
		t := b[0]
		f.typ = t &^ streamFin
		f.fin = t&streamFin != 0
		b = b[1:]

		switch f.typ {
		case framePing:
		case frameAck:
			if len(b) < 9 {
				return nil, errMalformed
			}
			hi := binary.BigEndian.Uint32(b)
			f.delay = binary.BigEndian.Uint16(b[4:])
			n := int(b[6])
			first := uint32(binary.BigEndian.Uint16(b[7:]))
			b = b[9:]
			if n == 0 || first > hi || len(b) < (n-1)*4 {
				return nil, errMalformed
			}
			f.ranges = append(f.ranges, ackRange{lo: hi - first, hi: hi})
			for range n - 1 {
				prev := f.ranges[len(f.ranges)-1].lo
				gap := uint32(binary.BigEndian.Uint16(b))
				length := uint32(binary.BigEndian.Uint16(b[2:]))
				b = b[4:]
				if prev < gap+1 {
					return nil, errMalformed
				}
				rhi := prev - gap - 1
				if length > rhi {
					return nil, errMalformed
				}
				f.ranges = append(f.ranges, ackRange{lo: rhi - length, hi: rhi})
			}
		case frameStream:
			if len(b) < streamFrameHeader-1 {
				return nil, errMalformed
			}
			f.stream = binary.BigEndian.Uint32(b)
			f.route = b[4]
			f.off = binary.BigEndian.Uint64(b[5:])
			n := int(binary.BigEndian.Uint16(b[13:]))
			b = b[15:]
			if len(b) < n {
				return nil, errMalformed
			}
			f.data, b = b[:n], b[n:]
		case frameDatagram:
			if len(b) < datagramHeaderSize-1 {
				return nil, errMalformed
			}
			f.stream = binary.BigEndian.Uint32(b)
			f.route = b[4]
			f.seq = binary.BigEndian.Uint32(b[5:])
			n := int(binary.BigEndian.Uint16(b[9:]))
			b = b[11:]
			if len(b) < n {
				return nil, errMalformed
			}
			f.data, b = b[:n], b[n:]
		case frameWindow:
			if len(b) < windowFrameSize-1 {
				return nil, errMalformed
			}
			f.stream = binary.BigEndian.Uint32(b)
			f.off = binary.BigEndian.Uint64(b[4:])
			b = b[12:]
		case frameReset:
			if len(b) < resetFrameSize-1 {
				return nil, errMalformed
			}
			f.stream = binary.BigEndian.Uint32(b)
			b = b[4:]
		default:
			return nil, errMalformed
		}
		out = append(out, f)
	}
	return out, nil
}

// rangeSet tracks received packet numbers as disjoint ranges, highest first
type rangeSet struct {
	ranges []ackRange
}

// add records a packet number, reporting false if it was already present
func (r *rangeSet) add(pn uint32) bool {
	for i := range r.ranges {
		cur := &r.ranges[i]
		if pn >= cur.lo && pn <= cur.hi {
			return false
		}
		if pn == cur.hi+1 {
			cur.hi = pn
			if i > 0 && r.ranges[i-1].lo == pn+1 {
				r.ranges[i-1].lo = cur.lo
				r.ranges = append(r.ranges[:i], r.ranges[i+1:]...)
			}
			return true
		}
		if pn+1 == cur.lo {
			cur.lo = pn
			if i+1 < len(r.ranges) && r.ranges[i+1].hi+1 == pn {
				cur.lo = r.ranges[i+1].lo
				r.ranges = append(r.ranges[:i+1], r.ranges[i+2:]...)
			}
			return true
		}
		if pn > cur.hi {
			r.ranges = append(r.ranges[:i], append([]ackRange{{pn, pn}}, r.ranges[i:]...)...)
			r.trim()
			return true
		}
	}
	r.ranges = append(r.ranges, ackRange{pn, pn})
	r.trim()
	return true
}

// trim keeps only the newest ranges an ack frame can carry
func (r *rangeSet) trim() {
	if len(r.ranges) > maxAckRanges {
		r.ranges = r.ranges[:maxAckRanges]
	}
}

// contains reports whether pn was recorded or is older than everything still tracked
func (r *rangeSet) contains(pn uint32) bool {
	if len(r.ranges) == 0 {
		return false
	}
	if pn < r.ranges[len(r.ranges)-1].lo && len(r.ranges) == maxAckRanges {
		return true
	}
	for _, cur := range r.ranges {
		if pn >= cur.lo && pn <= cur.hi {
			return true
		}
	}
	return false
}
