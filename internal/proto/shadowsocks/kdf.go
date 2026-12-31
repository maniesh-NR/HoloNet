package shadowsocks

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
)

// evpBytesToKey stretches a password into keyLen bytes using OpenSSL's
// EVP_BytesToKey with MD5 and a single iteration, as required by the
// Shadowsocks spec for SIP002 passwords.
func evpBytesToKey(password string, keyLen int) []byte {
	var prev []byte
	out := make([]byte, 0, keyLen+md5.Size)
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

// hkdfSHA1 implements RFC 5869 Extract+Expand with SHA-1. SHA-1 here is the
// mandated PRF of the Shadowsocks AEAD subkey derivation ("ss-subkey"), not a
// general-purpose choice; inputs are high-entropy keys and random salts.
func hkdfSHA1(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha1.Size)
	}
	extractor := hmac.New(sha1.New, salt)
	extractor.Write(ikm)
	prk := extractor.Sum(nil)
	return hkdfSHA1Expand(prk, info, length)
}

// hkdfSHA1Expand implements RFC 5869 §2.3 with SHA-1.
func hkdfSHA1Expand(prk, info []byte, length int) []byte {
	if length <= 0 {
		return nil
	}
	const hashLen = sha1.Size
	var t, okm []byte
	for i := byte(1); len(okm) < length; i++ {
		h := hmac.New(sha1.New, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{i})
		t = h.Sum(nil)
		okm = append(okm, t...)
	}
	return okm[:length]
}
