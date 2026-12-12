package config

import (
	"bytes"
	"compress/flate"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/google/uuid"
)

const (
	binaryVersion = 1 // First byte of a binary client config

	flagPublic        = 1 << 0 // Platform entry flag, public
	flagSignalingOnly = 1 << 1 // Platform entry flag, signaling only

	uuidText = 0 // UUID stored as text
	uuidRaw  = 1 // UUID stored as 16 bytes
)

// binWriter appends length-prefixed values to a buffer
type binWriter struct {
	bytes.Buffer
}

func (w *binWriter) uvarint(n int) {
	w.Write(binary.AppendUvarint(nil, uint64(n)))
}

func (w *binWriter) varint(n int) {
	w.Write(binary.AppendVarint(nil, int64(n)))
}

func (w *binWriter) blob(b []byte) {
	w.uvarint(len(b))
	w.Write(b)
}

func (w *binWriter) str(s string) {
	w.blob([]byte(s))
}

// binReader reads values written by binWriter, keeping the first error
type binReader struct {
	data []byte
	err  error
}

func (r *binReader) fail(msg string) {
	if r.err == nil {
		r.err = errors.New(msg)
	}
}

func (r *binReader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}

	n, size := binary.Uvarint(r.data)
	if size <= 0 {
		r.fail("truncated or malformed number")
		return 0
	}

	r.data = r.data[size:]
	return n
}

func (r *binReader) varint() int {
	if r.err != nil {
		return 0
	}

	n, size := binary.Varint(r.data)
	if size <= 0 || n < math.MinInt32 || n > math.MaxInt32 {
		r.fail("truncated or malformed number")
		return 0
	}

	r.data = r.data[size:]
	return int(n)
}

// count reads an element count, every element takes at least one byte
func (r *binReader) count() int {
	n := r.uvarint()
	if n > uint64(len(r.data)) {
		r.fail("count exceeds remaining data")
		return 0
	}

	return int(n)
}

func (r *binReader) blob() []byte {
	n := r.count()
	if r.err != nil {
		return nil
	}

	b := r.data[:n]
	r.data = r.data[n:]
	return b
}

func (r *binReader) str() string {
	return string(r.blob())
}

func (r *binReader) uuid() string {
	if r.byte() == uuidText {
		return r.str()
	}

	if r.err != nil || len(r.data) < 16 {
		r.fail("truncated uuid")
		return ""
	}

	id, err := uuid.FromBytes(r.data[:16])
	if err != nil {
		r.fail("malformed uuid")
		return ""
	}

	r.data = r.data[16:]
	return id.String()
}

func (r *binReader) byte() byte {
	if r.err != nil {
		return 0
	}

	if len(r.data) == 0 {
		r.fail("unexpected end of data")
		return 0
	}

	b := r.data[0]
	r.data = r.data[1:]
	return b
}

// marshalBinary encodes the config as a version byte, the deflated body and the raw public keys
func (c ClientConfig) marshalBinary() ([]byte, error) {
	var w binWriter
	w.str(c.Type)
	if id, err := uuid.Parse(c.UUID); err == nil && id.String() == c.UUID {
		w.WriteByte(uuidRaw)
		w.Write(id[:])
	} else {
		w.WriteByte(uuidText)
		w.str(c.UUID)
	}
	w.str(c.Name)

	routeIDs := c.RouteIDs()
	w.uvarint(len(routeIDs))
	for _, id := range routeIDs {
		route := c.Routes[id]
		w.str(id)
		w.str(route.Socket)
		w.varint(route.PortHint)
		w.str(route.Name)
	}

	var keys bytes.Buffer
	serverIDs := c.ServerIDs()
	w.uvarint(len(serverIDs))
	for _, id := range serverIDs {
		server := c.Servers[id]
		pubKey, err := base64.StdEncoding.DecodeString(server.PubKey)
		if err != nil {
			return nil, fmt.Errorf("server %s: invalid public key: %w", id, err)
		}

		if len(pubKey) != 0 && len(pubKey) != mlkem.EncapsulationKeySize768 {
			return nil, fmt.Errorf("server %s: invalid public key size: %d", id, len(pubKey))
		}

		w.str(id)
		if len(pubKey) != 0 {
			w.WriteByte(1)
			keys.Write(pubKey)
		} else {
			w.WriteByte(0)
		}
		w.str(server.Gateway)
		w.str(server.Cloak)
		w.varint(server.Fallback.Retries)
		if server.Fallback.RandomizeOrder {
			w.WriteByte(1)
		} else {
			w.WriteByte(0)
		}

		entryIDs := server.Platforms.IDs()
		w.uvarint(len(entryIDs))
		for _, entryID := range entryIDs {
			entry, _ := server.Platforms.Get(entryID)
			var flags byte
			if entry.Public {
				flags |= flagPublic
			}
			if entry.SignalingOnly {
				flags |= flagSignalingOnly
			}

			w.str(entryID)
			w.str(entry.Platform)
			w.WriteByte(flags)
			w.str(entry.Name)
			w.varint(entry.Priority)

			namespaces := sortedKeys(entry.Sections)
			w.uvarint(len(namespaces))
			for _, ns := range namespaces {
				w.str(ns)
				w.blob(entry.Sections[ns])
			}
		}
	}

	// Keys are random, so they stay outside the deflate stream
	var body bytes.Buffer
	fw, err := flate.NewWriter(&body, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := fw.Write(w.Bytes()); err != nil {
		return nil, err
	}
	if err := fw.Close(); err != nil {
		return nil, err
	}

	var out binWriter
	out.WriteByte(binaryVersion)
	out.blob(body.Bytes())
	out.Write(keys.Bytes())
	return out.Bytes(), nil
}

// parseBinary decodes a config written by marshalBinary
func parseBinary(data []byte) (*ClientConfig, error) {
	if len(data) == 0 || data[0] != binaryVersion {
		return nil, errors.New("unsupported config format, regenerate the config")
	}

	outer := &binReader{data: data[1:]}
	compressed := outer.blob()
	if outer.err != nil {
		return nil, outer.err
	}
	keys := outer.data

	body, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(compressed)), maxURLConfigSz))
	if err != nil {
		return nil, err
	}

	r := &binReader{data: body}
	cfg := &ClientConfig{
		Type:    r.str(),
		UUID:    r.uuid(),
		Name:    r.str(),
		Routes:  map[string]ClientRoute{},
		Servers: map[string]ClientServer{},
	}

	for range r.count() {
		id := r.str()
		if _, dup := cfg.Routes[id]; dup {
			r.fail(fmt.Sprintf("duplicate route id %q", id))
		}
		cfg.Routes[id] = ClientRoute{Socket: r.str(), PortHint: r.varint(), Name: r.str()}
	}

	for range r.count() {
		id := r.str()
		if _, dup := cfg.Servers[id]; dup {
			r.fail(fmt.Sprintf("duplicate server id %q", id))
		}

		server := ClientServer{Platforms: NewPlatformMap()}
		if r.byte() != 0 {
			if len(keys) < mlkem.EncapsulationKeySize768 {
				r.fail("truncated public key")
			} else {
				server.PubKey = base64.StdEncoding.EncodeToString(keys[:mlkem.EncapsulationKeySize768])
				keys = keys[mlkem.EncapsulationKeySize768:]
			}
		}
		server.Gateway = r.str()
		server.Cloak = r.str()
		server.Fallback.Retries = r.varint()
		server.Fallback.RandomizeOrder = r.byte() != 0

		for range r.count() {
			entryID := r.str()
			if _, dup := server.Platforms.Get(entryID); dup {
				r.fail(fmt.Sprintf("duplicate platform id %q", entryID))
			}

			entry := PlatformEntry{Platform: r.str()}
			flags := r.byte()
			entry.Public = flags&flagPublic != 0
			entry.SignalingOnly = flags&flagSignalingOnly != 0
			entry.Name = r.str()
			entry.Priority = r.varint()

			if n := r.count(); n > 0 {
				entry.Sections = make(Sections, n)
				for range n {
					ns := r.str()
					entry.Sections[ns] = json.RawMessage(r.blob())
				}
			}

			server.Platforms.Set(entryID, entry)
		}

		cfg.Servers[id] = server
	}

	if r.err == nil && (len(r.data) > 0 || len(keys) > 0) {
		r.fail("unexpected trailing data")
	}
	if r.err != nil {
		return nil, r.err
	}

	return cfg, nil
}
