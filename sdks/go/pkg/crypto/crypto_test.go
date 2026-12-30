package crypto

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"testing"
)

func TestChannelKeyVectors(t *testing.T) {
	vectors := []struct {
		userKey       string
		listenKeyHex  string
		peekKeyHex    string
		generalSecHex string
	}{
		{
			"BiglyBT: General: Help",
			"ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed",
			"ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed",
			"5486c483a44d935fc80568ecdb671cb4",
		},
		{
			"General: Help",
			"dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5",
			"dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5",
			"b89f28a2e65166b69149b3363f397fab",
		},
		{
			"BiglyBT: General: Announce",
			"6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a",
			"6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a",
			"4d280f4fbcac7fcc2f654dcd0479f4b1",
		},
		{
			"BiglyBT: Beta: Chat",
			"e6b49e17aab005d79a14e71495334f38b239d668",
			"e6b59e17aab005d79a14e71495334f38b239d668",
			"c9ce5b1301ef0487c12435915be3c6f6",
		},
	}

	hb := sha1.Sum([]byte(HandlerBaseKey))
	if !bytes.Equal(hb[:], HandlerBaseKeyBytes[:]) {
		t.Fatalf("HandlerBaseKeyBytes mismatch: %x", hb)
	}

	for _, v := range vectors {
		k := DeriveChannelKeys([]byte(v.userKey))
		if got := hex.EncodeToString(k.DHTListenKey[:]); got != v.listenKeyHex {
			t.Errorf("%q listenKey: got %s, want %s", v.userKey, got, v.listenKeyHex)
		}
		if got := hex.EncodeToString(k.PeekXferKey[:]); got != v.peekKeyHex {
			t.Errorf("%q peekKey: got %s, want %s", v.userKey, got, v.peekKeyHex)
		}
		if got := hex.EncodeToString(k.GeneralSecret[:]); got != v.generalSecHex {
			t.Errorf("%q generalSecret: got %s, want %s", v.userKey, got, v.generalSecHex)
		}
	}
}

func TestPrime192v2(t *testing.T) {
	c := Prime192v2()
	p := c.Params()

	// Verify G is on curve and n * G = O.
	if !c.IsOnCurve(p.Gx, p.Gy) {
		t.Fatal("generator G is not on prime192v2")
	}
	ox, oy := c.ScalarBaseMult(p.N.Bytes())
	if ox.Sign() != 0 || oy.Sign() != 0 {
		t.Fatalf("n*G != O: got (%s, %s)", ox.String(), oy.String())
	}

	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.PublicKeyBytes()
	if len(pub) != 49 || pub[0] != 0x04 {
		t.Fatalf("bad pubkey format: len=%d prefix=%x", len(pub), pub[0])
	}

	msg := []byte("biglybt azmsgsync test payload")
	sig, err := kp.SignSHA1(msg)
	if err != nil {
		t.Fatalf("SignSHA1: %v", err)
	}
	if !VerifySHA1(pub, msg, sig) {
		t.Fatal("VerifySHA1 failed on valid signature")
	}
	if VerifySHA1(pub, []byte("tampered"), sig) {
		t.Fatal("VerifySHA1 succeeded on tampered message")
	}

	// ECDH symmetry.
	kp2, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 2: %v", err)
	}
	s1, err := kp.ECDH(kp2.PublicKeyBytes())
	if err != nil {
		t.Fatalf("ECDH 1: %v", err)
	}
	s2, err := kp2.ECDH(kp.PublicKeyBytes())
	if err != nil {
		t.Fatalf("ECDH 2: %v", err)
	}
	if !bytes.Equal(s1, s2) {
		t.Fatalf("ECDH mismatch: %x != %x", s1, s2)
	}
}

func TestAESCBC(t *testing.T) {
	k := DeriveChannelKeys([]byte(CommunityChatKey))
	pt := []byte("hello decentralized chat world")
	ct, err := EncryptAESCBC(k.GeneralSecret[:], pt)
	if err != nil {
		t.Fatalf("EncryptAESCBC: %v", err)
	}
	dec, err := DecryptAESCBC(k.GeneralSecret[:], ct)
	if err != nil {
		t.Fatalf("DecryptAESCBC: %v", err)
	}
	if !bytes.Equal(pt, dec) {
		t.Fatalf("decrypted mismatch: got %q, want %q", dec, pt)
	}
}

func TestBloomFilter(t *testing.T) {
	bf := NewBloomFilterAddOnly(129)
	id1 := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	id2 := []byte{9, 10, 11, 12, 13, 14, 15, 16}
	bf.Add(id1)
	if !bf.Contains(id1) {
		t.Fatal("expected bf to contain id1")
	}
	if bf.Contains(id2) {
		t.Fatal("did not expect bf to contain id2")
	}
	bf2, err := BloomFilterFromMap(bf.ToMap())
	if err != nil {
		t.Fatalf("BloomFilterFromMap: %v", err)
	}
	if !bf2.Contains(id1) || bf2.Count != 1 || bf2.Max != 129 {
		t.Fatal("round-tripped bloom filter mismatch")
	}
}
