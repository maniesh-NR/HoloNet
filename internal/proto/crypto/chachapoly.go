package crypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// chacha20Poly1305 implements cipher.AEAD per RFC 8439 §2.8.
type chacha20Poly1305 struct{ key [32]byte }

// NewChaCha20Poly1305 returns an AEAD with 12-byte nonces and a 16-byte
// overhead, constructed from scratch per RFC 8439.
func NewChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("crypto: ChaCha20-Poly1305 requires a 32-byte key")
	}
	a := &chacha20Poly1305{}
	copy(a.key[:], key)
	return a, nil
}

func (a *chacha20Poly1305) NonceSize() int { return 12 }
func (a *chacha20Poly1305) Overhead() int  { return 16 }

// oneTimeKey derives the Poly1305 one-time key (RFC 8439 §2.6).
func (a *chacha20Poly1305) oneTimeKey(nonce []byte) [32]byte {
	var block [64]byte
	chachaBlock(&block, a.key[:], 0, nonce)
	var otk [32]byte
	copy(otk[:], block[:32])
	return otk
}

// macData assembles AAD || pad || ct || pad || lengths (RFC 8439 §2.8).
func macData(otk *[32]byte, aad, ct []byte) [16]byte {
	mac := newPoly1305(otk)
	var pad [16]byte
	upd := func(b []byte) {
		mac.update(b)
		if r := len(b) % 16; r != 0 {
			mac.update(pad[:16-r])
		}
	}
	upd(aad)
	upd(ct)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	mac.update(lens[:])
	var out [16]byte
	mac.finish(&out)
	return out
}

func (a *chacha20Poly1305) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 12 {
		panic("crypto: chacha20poly1305: bad nonce length")
	}
	otk := a.oneTimeKey(nonce)
	ret, out := sliceForAppend(dst, len(plaintext)+16)
	ct := out[:len(plaintext)]
	copy(ct, ChaCha20XOR(a.key[:], 1, nonce, plaintext))
	tag := macData(&otk, additionalData, ct)
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (a *chacha20Poly1305) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 12 {
		return nil, errors.New("crypto: chacha20poly1305: bad nonce length")
	}
	if len(ciphertext) < 16 {
		return nil, errors.New("crypto: chacha20poly1305: message too short")
	}
	ct := ciphertext[:len(ciphertext)-16]
	tag := ciphertext[len(ciphertext)-16:]
	otk := a.oneTimeKey(nonce)
	expect := macData(&otk, additionalData, ct)
	if subtle.ConstantTimeCompare(expect[:], tag) != 1 {
		return nil, errors.New("crypto: chacha20poly1305: message authentication failed")
	}
	ret, out := sliceForAppend(dst, len(ct))
	copy(out, ChaCha20XOR(a.key[:], 1, nonce, ct))
	return ret, nil
}

// sliceForAppend extends in by n bytes, reusing spare capacity when
// possible (standard crypto idiom).
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}
