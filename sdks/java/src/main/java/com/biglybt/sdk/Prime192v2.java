package com.biglybt.sdk;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Pure Java BigInteger implementation of the X9.62 {@code prime192v2} elliptic curve
 * (OID 1.2.840.10045.3.1.2) for BiglyBT {@code azmsgsync} ECDSA-SHA1 and ECDH.
 * OpenJDK 17 disables {@code prime192v2} in SunEC, so this self-contained implementation
 * guarantees 100% offline, dependency-free interoperability.
 */
public final class Prime192v2 {

    public static final BigInteger P = new BigInteger("fffffffffffffffffffffffffffffffeffffffffffffffff", 16);
    public static final BigInteger A = new BigInteger("fffffffffffffffffffffffffffffffefffffffffffffffc", 16);
    public static final BigInteger B = new BigInteger("cc22d6dfb95c6b25e49c0d6364a4e5980c393aa21668d953", 16);
    public static final BigInteger GX = new BigInteger("eea2bae7e1497842f2de7769cfe9c989c072ad696f48034a", 16);
    public static final BigInteger GY = new BigInteger("6574d11d69b6ec7a672bb82a083df2f2b0847de970b2de15", 16);
    public static final BigInteger N = new BigInteger("fffffffffffffffffffffffe5fb1a724dc80418648d8dd31", 16);
    public static final int COORD_BYTES = 24;
    public static final int PUBKEY_BYTES = 49; // 0x04 || X(24) || Y(24)

    public static final Point G = new Point(GX, GY);
    public static final Point INFINITY = new Point(null, null);

    private static final BigInteger TWO = BigInteger.valueOf(2);
    private static final BigInteger THREE = BigInteger.valueOf(3);
    private static final SecureRandom RNG = new SecureRandom();

    private Prime192v2() {}

    public record Point(BigInteger x, BigInteger y) {
        public boolean isInfinity() {
            return x == null || y == null;
        }
    }

    public record KeyPair(BigInteger privateD, byte[] publicKey49) {
        public byte[] privateBytes() {
            return toFixedLength(privateD, COORD_BYTES);
        }
    }

    public static KeyPair generateKeyPair() {
        BigInteger d;
        do {
            d = new BigInteger(N.bitLength(), RNG);
        } while (d.signum() <= 0 || d.compareTo(N) >= 0);
        Point Q = multiply(G, d);
        return new KeyPair(d, encodePublicKey(Q));
    }

    public static boolean isOnCurve(Point pt) {
        if (pt.isInfinity()) return false;
        if (pt.x.signum() < 0 || pt.x.compareTo(P) >= 0) return false;
        if (pt.y.signum() < 0 || pt.y.compareTo(P) >= 0) return false;
        BigInteger lhs = pt.y.multiply(pt.y).mod(P);
        BigInteger rhs = pt.x.modPow(THREE, P).add(A.multiply(pt.x)).add(B).mod(P);
        return lhs.equals(rhs);
    }

    public static Point add(Point p1, Point p2) {
        if (p1.isInfinity()) return p2;
        if (p2.isInfinity()) return p1;

        if (p1.x.equals(p2.x)) {
            if (p1.y.equals(p2.y)) {
                return twice(p1);
            }
            return INFINITY;
        }

        BigInteger num = p2.y.subtract(p1.y).mod(P);
        BigInteger den = p2.x.subtract(p1.x).mod(P);
        BigInteger lambda = num.multiply(den.modInverse(P)).mod(P);

        BigInteger xr = lambda.multiply(lambda).subtract(p1.x).subtract(p2.x).mod(P);
        BigInteger yr = lambda.multiply(p1.x.subtract(xr)).subtract(p1.y).mod(P);
        return new Point(xr, yr);
    }

    public static Point twice(Point p) {
        if (p.isInfinity() || p.y.signum() == 0) return INFINITY;

        BigInteger num = THREE.multiply(p.x).multiply(p.x).add(A).mod(P);
        BigInteger den = TWO.multiply(p.y).mod(P);
        BigInteger lambda = num.multiply(den.modInverse(P)).mod(P);

        BigInteger xr = lambda.multiply(lambda).subtract(TWO.multiply(p.x)).mod(P);
        BigInteger yr = lambda.multiply(p.x.subtract(xr)).subtract(p.y).mod(P);
        return new Point(xr, yr);
    }

    public static Point multiply(Point base, BigInteger k) {
        if (base.isInfinity() || k.signum() == 0) return INFINITY;
        BigInteger scalar = k.mod(N);
        if (scalar.signum() == 0) return INFINITY;

        Point result = INFINITY;
        Point addend = base;
        for (int i = 0; i < scalar.bitLength(); i++) {
            if (scalar.testBit(i)) {
                result = add(result, addend);
            }
            addend = twice(addend);
        }
        return result;
    }

    public static byte[] encodePublicKey(Point q) {
        if (q.isInfinity()) {
            throw new IllegalArgumentException("Cannot encode point at infinity");
        }
        byte[] out = new byte[PUBKEY_BYTES];
        out[0] = 0x04;
        byte[] xb = toFixedLength(q.x, COORD_BYTES);
        byte[] yb = toFixedLength(q.y, COORD_BYTES);
        System.arraycopy(xb, 0, out, 1, COORD_BYTES);
        System.arraycopy(yb, 0, out, 1 + COORD_BYTES, COORD_BYTES);
        return out;
    }

    public static Point decodePublicKey(byte[] encoded) {
        if (encoded == null || encoded.length != PUBKEY_BYTES || encoded[0] != 0x04) {
            throw new IllegalArgumentException("Invalid uncompressed prime192v2 public key");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 1 + COORD_BYTES));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 1 + COORD_BYTES, PUBKEY_BYTES));
        Point pt = new Point(x, y);
        if (!isOnCurve(pt)) {
            throw new IllegalArgumentException("Decoded public key point is not on prime192v2");
        }
        return pt;
    }

    /**
     * Sign message bytes using SHA1withECDSA and return standard ASN.1 DER signature.
     */
    public static byte[] signSha1(BigInteger privateD, byte[] message) {
        BigInteger e = sha1HashToInt(message);
        BigInteger r, s;
        do {
            BigInteger k;
            do {
                k = new BigInteger(N.bitLength(), RNG);
            } while (k.signum() <= 0 || k.compareTo(N) >= 0);

            Point kp = multiply(G, k);
            r = kp.x.mod(N);
            if (r.signum() == 0) {
                s = BigInteger.ZERO;
                continue;
            }
            s = k.modInverse(N).multiply(e.add(r.multiply(privateD))).mod(N);
        } while (r.signum() == 0 || s.signum() == 0);

        return encodeDerSignature(r, s);
    }

    /**
     * Verify an ASN.1 DER SHA1withECDSA signature against a 49-byte uncompressed public key.
     */
    public static boolean verifySha1(byte[] pubKey49, byte[] message, byte[] derSignature) {
        try {
            Point q = decodePublicKey(pubKey49);
            BigInteger[] rs = decodeDerSignature(derSignature);
            BigInteger r = rs[0];
            BigInteger s = rs[1];
            if (r.signum() <= 0 || r.compareTo(N) >= 0 || s.signum() <= 0 || s.compareTo(N) >= 0) {
                return false;
            }
            BigInteger e = sha1HashToInt(message);
            BigInteger w = s.modInverse(N);
            BigInteger u1 = e.multiply(w).mod(N);
            BigInteger u2 = r.multiply(w).mod(N);
            Point pt = add(multiply(G, u1), multiply(q, u2));
            if (pt.isInfinity()) return false;
            return pt.x.mod(N).equals(r);
        } catch (Exception ex) {
            return false;
        }
    }

    public static byte[] ecdh(BigInteger privateD, byte[] peerPubKey49) {
        Point peer = decodePublicKey(peerPubKey49);
        Point shared = multiply(peer, privateD);
        if (shared.isInfinity()) {
            throw new IllegalStateException("ECDH resulted in point at infinity");
        }
        return toFixedLength(shared.x, COORD_BYTES);
    }

    public static byte[] fixSecret(byte[] secret) {
        if (secret.length == 24) {
            return secret.clone();
        }
        byte[] out = new byte[24];
        if (secret.length < 24) {
            System.arraycopy(secret, 0, out, 0, secret.length);
        } else {
            System.arraycopy(secret, secret.length - 24, out, 0, 24);
        }
        return out;
    }

    private static BigInteger sha1HashToInt(byte[] message) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            byte[] digest = md.digest(message);
            // SHA-1 is 160 bits < 192-bit curve order N, so direct positive BigInteger
            return new BigInteger(1, digest);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-1 unavailable", ex);
        }
    }

    public static byte[] encodeDerSignature(BigInteger r, BigInteger s) {
        byte[] rb = r.toByteArray();
        byte[] sb = s.toByteArray();
        int seqLen = 2 + rb.length + 2 + sb.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream(2 + seqLen);
        out.write(0x30);
        out.write(seqLen);
        out.write(0x02);
        out.write(rb.length);
        out.write(rb, 0, rb.length);
        out.write(0x02);
        out.write(sb.length);
        out.write(sb, 0, sb.length);
        return out.toByteArray();
    }

    public static BigInteger[] decodeDerSignature(byte[] der) {
        if (der == null || der.length < 8 || der[0] != 0x30) {
            throw new IllegalArgumentException("Invalid DER sequence");
        }
        int idx = 1;
        int seqLen = der[idx++] & 0xFF;
        if (seqLen != der.length - 2) {
            throw new IllegalArgumentException("DER sequence length mismatch");
        }
        if (der[idx++] != 0x02) throw new IllegalArgumentException("Expected INTEGER tag for r");
        int rLen = der[idx++] & 0xFF;
        if (idx + rLen > der.length) throw new IllegalArgumentException("Truncated r");
        BigInteger r = new BigInteger(Arrays.copyOfRange(der, idx, idx + rLen));
        idx += rLen;

        if (idx >= der.length || der[idx++] != 0x02) throw new IllegalArgumentException("Expected INTEGER tag for s");
        int sLen = der[idx++] & 0xFF;
        if (idx + sLen != der.length) throw new IllegalArgumentException("Invalid s length");
        BigInteger s = new BigInteger(Arrays.copyOfRange(der, idx, idx + sLen));

        return new BigInteger[]{r, s};
    }

    private static byte[] toFixedLength(BigInteger v, int len) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[len];
        if (raw.length == len) {
            return raw;
        }
        if (raw.length > len) {
            // strip leading sign byte(s)
            System.arraycopy(raw, raw.length - len, out, 0, len);
        } else {
            System.arraycopy(raw, 0, out, len - raw.length, raw.length);
        }
        return out;
    }
}
