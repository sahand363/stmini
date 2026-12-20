package main

// Salamander-style obfuscation for the QUIC carrier (STmini v0.1.3).
//
// DPI on the Iran -> abroad path drops packets that look like QUIC (long
// header Initial packets) while plain UDP passes. Every QUIC packet is
// therefore sent as  salt(8) || packet XOR BLAKE2b-256(key || salt)
// so the wire shows only random-looking UDP, as Hysteria's Salamander does.
// The key comes from the node's join token, so both sides share it and an
// observer cannot strip the layer.

import (
	"crypto/rand"
	"net"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const quicObfsSaltLen = 8

func quicObfsKey(authKey []byte) []byte {
	h := blake2b.Sum256(append([]byte("stmini-quic-obfs-v1"), authKey...))
	return h[:]
}

func quicObfsXOR(key, salt, dst, src []byte) {
	var in [64]byte
	n := copy(in[:], key)
	n += copy(in[n:], salt)
	ks := blake2b.Sum256(in[:n])
	for i := range src {
		dst[i] = src[i] ^ ks[i%len(ks)]
	}
}

// quicObfsConn wraps the UDP socket under a quic.Transport. A client conn has
// one key; a shared listener holds one key per node and remembers which key
// each remote address uses.
type quicObfsConn struct {
	net.PacketConn

	mu     sync.RWMutex
	keys   map[string][]byte // owner (peer ID) -> key
	byAddr map[string][]byte // remote addr -> key that decoded it
	bufs   sync.Pool
}

func newQUICObfsConn(pc net.PacketConn) *quicObfsConn {
	c := &quicObfsConn{
		PacketConn: pc,
		keys:       map[string][]byte{},
		byAddr:     map[string][]byte{},
	}
	c.bufs.New = func() any { b := make([]byte, 65536); return &b }
	return c
}

func (c *quicObfsConn) setKey(owner string, key []byte) {
	c.mu.Lock()
	c.keys[owner] = key
	c.mu.Unlock()
}

func (c *quicObfsConn) removeKey(owner string) {
	c.mu.Lock()
	if k, ok := c.keys[owner]; ok {
		delete(c.keys, owner)
		for a, v := range c.byAddr {
			if string(v) == string(k) {
				delete(c.byAddr, a)
			}
		}
	}
	c.mu.Unlock()
}

func (c *quicObfsConn) keyFor(addr net.Addr) []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if k, ok := c.byAddr[addr.String()]; ok {
		return k
	}
	for _, k := range c.keys {
		return k
	}
	return nil
}

func (c *quicObfsConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	key := c.keyFor(addr)
	if key == nil {
		return len(p), nil // no node bound: drop silently
	}
	bp := c.bufs.Get().(*[]byte)
	defer c.bufs.Put(bp)
	out := (*bp)[:quicObfsSaltLen+len(p)]
	if _, err := rand.Read(out[:quicObfsSaltLen]); err != nil {
		return 0, err
	}
	quicObfsXOR(key, out[:quicObfsSaltLen], out[quicObfsSaltLen:], p)
	if _, err := c.PacketConn.WriteTo(out, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *quicObfsConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := c.bufs.Get().(*[]byte)
	defer c.bufs.Put(bp)
	buf := *bp
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= quicObfsSaltLen || n-quicObfsSaltLen > len(p) {
			continue
		}
		salt, body := buf[:quicObfsSaltLen], buf[quicObfsSaltLen:n]
		as := addr.String()
		c.mu.RLock()
		known, hasKnown := c.byAddr[as]
		cands := make([][]byte, 0, len(c.keys)+1)
		if hasKnown {
			cands = append(cands, known)
		}
		for _, k := range c.keys {
			if !hasKnown || string(k) != string(known) {
				cands = append(cands, k)
			}
		}
		c.mu.RUnlock()
		for i, k := range cands {
			quicObfsXOR(k, salt, p, body)
			// Every QUIC v1 packet has the fixed bit (0x40) set. With one
			// node (the normal case) the first key is used as is.
			if len(cands) > 1 && p[0]&0x40 == 0 && i < len(cands)-1 {
				continue
			}
			if !hasKnown || string(k) != string(known) {
				c.mu.Lock()
				c.byAddr[as] = k
				c.mu.Unlock()
			}
			return len(body), addr, nil
		}
	}
}
