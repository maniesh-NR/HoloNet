package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
)

// HKDF per RFC 5869, built on stdlib HMAC/SHA-2.

// HKDFSHA256 performs Extract+Expand with SHA-256.
func HKDFSHA256(ikm, salt, info []byte, length int) []byte {
	return HKDF(sha256.New, ikm, salt, info, length)
}

// HKDFSHA384 performs Extract+Expand with SHA-384.
func HKDFSHA384(ikm, salt, info []byte, length int) []byte {
	return HKDF(sha512.New384, ikm, salt, info, length)
}

// HKDFSHA512 performs Extract+Expand with SHA-512.
func HKDFSHA512(ikm, salt, info []byte, length int) []byte {
	return HKDF(sha512.New, ikm, salt, info, length)
}

// HKDF runs RFC 5869 Extract then Expand.
func HKDF(newHash func() hash.Hash, ikm, salt, info []byte, length int) []byte {
	prk := HKDFExtract(newHash, salt, ikm)
	return HKDFExpand(newHash, prk, info, length)
}

// HKDFExtract implements RFC 5869 §2.2.
func HKDFExtract(newHash func() hash.Hash, salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, newHash().Size())
	}
	h := hmac.New(newHash, salt)
	h.Write(ikm)
	return h.Sum(nil)
}

// HKDFExpand implements RFC 5869 §2.3.
func HKDFExpand(newHash func() hash.Hash, prk, info []byte, length int) []byte {
	outLen := newHash().Size()
	if length <= 0 {
		return nil
	}
	n := (length + outLen - 1) / outLen
	if n > 255 {
		panic("crypto: hkdf expand length too large")
	}
	var t, okm []byte
	for i := 1; i <= n; i++ {
		h := hmac.New(newHash, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{byte(i)})
		t = h.Sum(nil)
		okm = append(okm, t...)
	}
	return okm[:length]
}

// TLS13ExpandLabel implements HKDF-Expand-Label (RFC 8446 §7.1) as used by
// the QUIC packet protection derivation (RFC 9001 §5).
func TLS13ExpandLabel(newHash func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	hkdfLabel := binary.BigEndian.AppendUint16(nil, uint16(length))
	lab := append([]byte("tls13 "), label...)
	hkdfLabel = append(hkdfLabel, byte(len(lab)))
	hkdfLabel = append(hkdfLabel, lab...)
	hkdfLabel = append(hkdfLabel, byte(len(context)))
	hkdfLabel = append(hkdfLabel, context...)
	return HKDFExpand(newHash, secret, hkdfLabel, length)
}
