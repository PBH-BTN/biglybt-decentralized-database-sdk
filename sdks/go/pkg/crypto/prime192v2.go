package crypto

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// prime192v2 (X9.62 OID 1.2.840.10045.3.1.2) domain parameters from BiglyBT's
// X962NamedCurves.java (includes the BouncyCastle typo fix in n: F -> E at byte 11).
var (
	prime192v2Params *elliptic.CurveParams
	prime192v2A      *big.Int
)

func init() {
	prime192v2Params = &elliptic.CurveParams{
		Name:    "prime192v2",
		BitSize: 192,
		P:       mustHexBigInt("fffffffffffffffffffffffffffffffeffffffffffffffff"),
		N:       mustHexBigInt("fffffffffffffffffffffffe5fb1a724dc80418648d8dd31"),
		B:       mustHexBigInt("cc22d6dfb95c6b25e49c0d6364a4e5980c393aa21668d953"),
		Gx:      mustHexBigInt("eea2bae7e1497842f2de7769cfe9c989c072ad696f48034a"),
		Gy:      mustHexBigInt("6574d11d69b6ec7a672bb82a083df2f2b0847de970b2de15"),
	}
	prime192v2A = mustHexBigInt("fffffffffffffffffffffffffffffffefffffffffffffffc")
}

func mustHexBigInt(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid hex bigint: " + s)
	}
	return v
}

// Prime192v2 returns the elliptic.Curve for X9.62 prime192v2.
func Prime192v2() elliptic.Curve {
	return prime192v2Params
}

// Prime192v2A returns the curve coefficient a = p - 3.
func Prime192v2A() *big.Int {
	return new(big.Int).Set(prime192v2A)
}

// KeyPair holds a prime192v2 private/public key pair.
type KeyPair struct {
	D *big.Int // Private scalar in [1, n-1]
	X *big.Int // Public key X coordinate
	Y *big.Int // Public key Y coordinate
}

// GenerateKeyPair generates a random prime192v2 key pair.
func GenerateKeyPair() (*KeyPair, error) {
	curve := Prime192v2()
	n := curve.Params().N
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	d, err := rand.Int(rand.Reader, nMinus1)
	if err != nil {
		return nil, err
	}
	d.Add(d, big.NewInt(1))
	x, y := curve.ScalarBaseMult(d.Bytes())
	return &KeyPair{D: d, X: x, Y: y}, nil
}

// PublicKeyBytes returns the 49-byte uncompressed X9.62 public key:
// 0x04 || X(24 bytes) || Y(24 bytes).
func (kp *KeyPair) PublicKeyBytes() []byte {
	return MarshalPublicKey(kp.X, kp.Y)
}

// MarshalPublicKey encodes (x, y) as 49-byte uncompressed X9.62 point.
func MarshalPublicKey(x, y *big.Int) []byte {
	out := make([]byte, 49)
	out[0] = 0x04
	xb := x.Bytes()
	yb := y.Bytes()
	copy(out[1+(24-len(xb)):25], xb)
	copy(out[25+(24-len(yb)):49], yb)
	return out
}

// UnmarshalPublicKey decodes a 49-byte uncompressed X9.62 public key and
// verifies that the point lies on prime192v2.
func UnmarshalPublicKey(pub []byte) (x, y *big.Int, err error) {
	if len(pub) != 49 || pub[0] != 0x04 {
		return nil, nil, fmt.Errorf("crypto: invalid prime192v2 public key length/prefix: %d", len(pub))
	}
	x = new(big.Int).SetBytes(pub[1:25])
	y = new(big.Int).SetBytes(pub[25:49])
	if !Prime192v2().IsOnCurve(x, y) {
		return nil, nil, errors.New("crypto: public key point is not on prime192v2")
	}
	return x, y, nil
}

type ecdsaSignature struct {
	R, S *big.Int
}

// SignSHA1 signs data using prime192v2 ECDSA-SHA1 and returns an ASN.1 DER signature.
func (kp *KeyPair) SignSHA1(data []byte) ([]byte, error) {
	curve := Prime192v2()
	n := curve.Params().N
	h := sha1.Sum(data)
	z := new(big.Int).SetBytes(h[:])
	// For SHA-1 (160 bits) < curve order (192 bits), z is already < 2^160 < n.
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))

	for {
		k, err := rand.Int(rand.Reader, nMinus1)
		if err != nil {
			return nil, err
		}
		k.Add(k, big.NewInt(1))

		rx, _ := curve.ScalarBaseMult(k.Bytes())
		r := new(big.Int).Mod(rx, n)
		if r.Sign() == 0 {
			continue
		}

		kInv := new(big.Int).ModInverse(k, n)
		if kInv == nil {
			continue
		}
		s := new(big.Int).Mul(r, kp.D)
		s.Add(s, z)
		s.Mul(s, kInv)
		s.Mod(s, n)
		if s.Sign() == 0 {
			continue
		}

		return asn1.Marshal(ecdsaSignature{R: r, S: s})
	}
}

// VerifySHA1 verifies an ASN.1 DER SHA1withECDSA signature against a 49-byte
// uncompressed prime192v2 public key.
func VerifySHA1(pubKey, data, sigDER []byte) bool {
	x, y, err := UnmarshalPublicKey(pubKey)
	if err != nil {
		return false
	}
	var sig ecdsaSignature
	rest, err := asn1.Unmarshal(sigDER, &sig)
	if err != nil || len(rest) != 0 {
		return false
	}
	if sig.R == nil || sig.S == nil {
		return false
	}
	curve := Prime192v2()
	n := curve.Params().N
	if sig.R.Sign() <= 0 || sig.R.Cmp(n) >= 0 || sig.S.Sign() <= 0 || sig.S.Cmp(n) >= 0 {
		return false
	}

	h := sha1.Sum(data)
	z := new(big.Int).SetBytes(h[:])

	w := new(big.Int).ModInverse(sig.S, n)
	if w == nil {
		return false
	}
	u1 := new(big.Int).Mul(z, w)
	u1.Mod(u1, n)
	u2 := new(big.Int).Mul(sig.R, w)
	u2.Mod(u2, n)

	x1, y1 := curve.ScalarBaseMult(u1.Bytes())
	x2, y2 := curve.ScalarMult(x, y, u2.Bytes())
	vx, vy := curve.Add(x1, y1, x2, y2)
	if vx.Sign() == 0 && vy.Sign() == 0 {
		return false
	}
	v := new(big.Int).Mod(vx, n)
	return v.Cmp(sig.R) == 0
}

// ECDH computes the raw 24-byte shared secret X coordinate with peerPub.
func (kp *KeyPair) ECDH(peerPub []byte) ([]byte, error) {
	px, py, err := UnmarshalPublicKey(peerPub)
	if err != nil {
		return nil, err
	}
	sx, _ := Prime192v2().ScalarMult(px, py, kp.D.Bytes())
	out := make([]byte, 24)
	sb := sx.Bytes()
	copy(out[24-len(sb):], sb)
	return out, nil
}
