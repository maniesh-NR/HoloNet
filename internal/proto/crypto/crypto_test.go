package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

// RFC 8439 §2.4.2 keystream vector.
func TestChaCha20RFC8439(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	nonce, _ := hex.DecodeString("000000090000004a00000000")
	want, _ := hex.DecodeString("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
	got := ChaCha20XOR(key, 1, nonce, make([]byte, 64))
	if !bytes.Equal(got, want) {
		t.Fatalf("keystream mismatch\n got %x\nwant %x", got, want)
	}
}

// RFC 8439 §2.5.2 Poly1305 vector.
func TestPoly1305RFC8439(t *testing.T) {
	key, _ := hex.DecodeString("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
	msg := []byte("Cryptographic Forum Research Group")
	var k [32]byte
	copy(k[:], key)
	mac := newPoly1305(&k)
	mac.update(msg)
	var tag [16]byte
	mac.finish(&tag)
	want, _ := hex.DecodeString("a8061dc1305136c6c22b8baf0c0127a9")
	if !bytes.Equal(tag[:], want) {
		t.Fatalf("tag mismatch\n got %x\nwant %x", tag[:], want)
	}
}

// RFC 8439 §2.8.2 AEAD vector (the "sunscreen" plaintext).
func TestChaCha20Poly1305RFC8439(t *testing.T) {
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT, _ := hex.DecodeString("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
		"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
		"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
		"3ff4def08e4b7a9de576d26586cec64b6116")
	wantTag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")

	aead, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	got := aead.Seal(nil, nonce, pt, aad)
	if !bytes.Equal(got[:len(pt)], wantCT) {
		t.Fatalf("ciphertext mismatch\n got %x\nwant %x", got[:len(pt)], wantCT)
	}
	if !bytes.Equal(got[len(pt):], wantTag) {
		t.Fatalf("tag mismatch\n got %x\nwant %x", got[len(pt):], wantTag)
	}
	back, err := aead.Open(nil, nonce, got, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, pt) {
		t.Fatal("open roundtrip mismatch")
	}
}

// RFC 5869 Test Case 1 (SHA-256).
func TestHKDFRFC5869(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	want, _ := hex.DecodeString("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
	got := HKDFSHA256(ikm, salt, info, 42)
	if !bytes.Equal(got, want) {
		t.Fatalf("okm mismatch\n got %x\nwant %x", got, want)
	}
}

// RFC 7693 Appendix B + vectors cross-checked against Python hashlib.
func TestBlake2s(t *testing.T) {
	h := NewBlake2s(nil)
	h.Write([]byte("abc"))
	if got := hex.EncodeToString(h.Sum(nil)); got != "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982" {
		t.Fatalf("blake2s(abc) = %s", got)
	}
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	hk := NewBlake2s(k)
	hk.Write([]byte("abc"))
	if got := hex.EncodeToString(hk.Sum(nil)); got != "a281f725754969a702f6fe36fc591b7def866e4b70173ece402fc01c064d6b65" {
		t.Fatalf("blake2s keyed = %s", got)
	}
	data := make([]byte, 24)
	for i := range data {
		data[i] = byte(i + 1)
	}
	hm := NewBlake2s(k)
	hm.Write(data)
	if got := hex.EncodeToString(hm.Sum(nil)); got != "ddb22bec7fb07bc568962385c021031df6473fdf035ceb0a85379a9053df1eb8" {
		t.Fatalf("blake2s wg-style mac = %s", got)
	}
	// Streaming equivalence: same digest regardless of write chunking.
	h1 := NewBlake2s(k)
	h1.Write(data)
	h2 := NewBlake2s(k)
	for i := 0; i < len(data); i++ {
		h2.Write(data[i : i+1])
	}
	if !bytes.Equal(h1.Sum(nil), h2.Sum(nil)) {
		t.Fatal("streaming blake2s mismatch")
	}
}

func TestBlake2b(t *testing.T) {
	h := NewBlake2b256()
	h.Write([]byte("abc"))
	if got := hex.EncodeToString(h.Sum(nil)); got != "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319" {
		t.Fatalf("blake2b-256(abc) = %s", got)
	}
	h2 := NewBlake2b256()
	msg := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog"), 3)
	h2.Write(msg)
	if got := hex.EncodeToString(h2.Sum(nil)); got != "448740f7d04d7b4b945630f8f70707a92aa5f8269807088cbb48a07b24866570" {
		t.Fatalf("blake2b-256(long) = %s", got)
	}
}

func TestChaCha20Poly1305Roundtrip(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	pt := make([]byte, 300)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(pt); err != nil {
		t.Fatal(err)
	}
	aead, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 15, 16, 17, 63, 64, 65, 255, 299} {
		msg := pt[:n]
		ct := aead.Seal(nil, nonce, msg, []byte("hdr"))
		back, err := aead.Open(nil, nonce, ct, []byte("hdr"))
		if err != nil || !bytes.Equal(back, msg) {
			t.Fatalf("roundtrip len=%d failed: %v", n, err)
		}
		ct[0] ^= 1
		if _, err := aead.Open(nil, nonce, ct, []byte("hdr")); err == nil {
			t.Fatalf("tampered ct accepted at len=%d", n)
		}
		ct[0] ^= 1
	}
}
