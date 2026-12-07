package check

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
)

// recordingConn keeps a copy of the first bytes the server sends, so the
// plaintext ServerHello (and TLS 1.2 ServerKeyExchange) can be read after
// crypto/tls has finished the handshake.
type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.buf.Len() < 32<<10 {
			c.buf.Write(p[:n])
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

var hrrRandom = []byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

// negotiatedGroup reads the key-exchange group from the server's plaintext
// handshake messages: the TLS 1.3 ServerHello key_share, or the TLS 1.2
// ServerKeyExchange named curve. hrr reports a HelloRetryRequest.
func negotiatedGroup(stream []byte) (group uint16, ok, hrr bool) {
	var hs []byte
	for len(stream) >= 5 {
		typ, l := stream[0], int(binary.BigEndian.Uint16(stream[3:]))
		if len(stream) < 5+l {
			break
		}
		if typ == 22 {
			hs = append(hs, stream[5:5+l]...)
		} else if typ == 23 {
			break // encrypted from here on
		}
		stream = stream[5+l:]
	}
	for len(hs) >= 4 {
		mt, ml := hs[0], int(hs[1])<<16|int(hs[2])<<8|int(hs[3])
		if len(hs) < 4+ml {
			break
		}
		msg := hs[:4+ml]
		switch mt {
		case 2: // ServerHello or HelloRetryRequest
			if len(msg) >= 38 && bytes.Equal(msg[6:38], hrrRandom) {
				hrr = true
			}
			if g, found, _ := serverHelloGroup(msg); found {
				group, ok = g, true
			}
		case 12: // TLS 1.2 ServerKeyExchange: curve_type 3 = named_curve
			if ml >= 3 && msg[4] == 3 {
				group, ok = binary.BigEndian.Uint16(msg[5:]), true
			}
		}
		hs = hs[4+ml:]
	}
	return group, ok, hrr
}
