use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::bencode::{self, Value};

// ============================================================================
// Hex & Random helpers
// ============================================================================

pub fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn to_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("hex string must have even length".into());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char '{}'", b as char)),
    }
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    // Fallback PRNG seeded by time + stack address
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let mut state = nanos ^ (&buf as *const _ as u64).rotate_left(17) ^ 0x9e3779b97f4a7c15;
    for chunk in buf.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let b = state.to_le_bytes();
        for (dst, src) in chunk.iter_mut().zip(b.iter()) {
            *dst = *src;
        }
    }
    buf
}

pub fn random_u64() -> u64 {
    let b = random_bytes(8);
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

pub fn random_i32() -> i32 {
    let b = random_bytes(4);
    i32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

// ============================================================================
// SHA-1 (FIPS 180-4)
// ============================================================================

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

// ============================================================================
// MD5 (RFC 1321)
// ============================================================================

pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut m = [0u32; 16];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// ============================================================================
// AES-128 / AES-192 CBC + PKCS#5/PKCS#7 Padding
// ============================================================================

const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

struct AesKey {
    nr: usize,
    round_keys: Vec<u8>,
}

impl AesKey {
    fn new(key: &[u8]) -> Result<Self, String> {
        let (nk, nr) = match key.len() {
            16 => (4, 10),
            24 => (6, 12),
            _ => return Err(format!("unsupported AES key length {}", key.len())),
        };
        let total_words = 4 * (nr + 1);
        let mut w = vec![0u8; total_words * 4];
        w[..key.len()].copy_from_slice(key);
        let mut i = nk;
        while i < total_words {
            let mut temp = [w[(i - 1) * 4], w[(i - 1) * 4 + 1], w[(i - 1) * 4 + 2], w[(i - 1) * 4 + 3]];
            if i % nk == 0 {
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[i / nk],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
            }
            for j in 0..4 {
                w[i * 4 + j] = w[(i - nk) * 4 + j] ^ temp[j];
            }
            i += 1;
        }
        Ok(Self { nr, round_keys: w })
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[i];
        }
        for round in 1..=self.nr {
            // SubBytes
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            // ShiftRows
            let t = s;
            s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
            s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
            s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
            // MixColumns
            if round < self.nr {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    s[i] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
                    s[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
                    s[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
                    s[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
                }
            }
            // AddRoundKey
            let rk = &self.round_keys[round * 16..(round + 1) * 16];
            for i in 0..16 {
                s[i] ^= rk[i];
            }
        }
        s
    }

    fn decrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        let rk = &self.round_keys[self.nr * 16..(self.nr + 1) * 16];
        for i in 0..16 {
            s[i] ^= rk[i];
        }
        for round in (0..self.nr).rev() {
            // InvShiftRows
            let t = s;
            s[1] = t[13]; s[5] = t[1]; s[9] = t[5]; s[13] = t[9];
            s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
            s[3] = t[7]; s[7] = t[11]; s[11] = t[15]; s[15] = t[3];
            // InvSubBytes
            for b in &mut s {
                *b = INV_SBOX[*b as usize];
            }
            // AddRoundKey
            let rk = &self.round_keys[round * 16..(round + 1) * 16];
            for i in 0..16 {
                s[i] ^= rk[i];
            }
            // InvMixColumns
            if round > 0 {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    s[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                    s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                    s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
                    s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
                }
            }
        }
        s
    }
}

/// Encrypts `plaintext` with AES-128-CBC or AES-192-CBC (selected by `key.len()`),
/// PKCS#5/PKCS#7 padding, prepending a random 16-byte IV.
pub fn aes_cbc_encrypt(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let iv_vec = random_bytes(16);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_vec);
    aes_cbc_encrypt_with_iv(key, &iv, plaintext)
}

pub fn aes_cbc_encrypt_with_iv(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let aes = AesKey::new(key)?;
    let pad_len = 16 - (plaintext.len() % 16);
    let mut padded = Vec::with_capacity(plaintext.len() + pad_len);
    padded.extend_from_slice(plaintext);
    padded.resize(plaintext.len() + pad_len, pad_len as u8);

    let mut out = Vec::with_capacity(16 + padded.len());
    out.extend_from_slice(iv);
    let mut prev = *iv;
    for chunk in padded.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let enc = aes.encrypt_block(&block);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    Ok(out)
}

/// Decrypts `IV(16) || CT` with AES-128-CBC or AES-192-CBC and removes PKCS#5/PKCS#7 padding.
pub fn aes_cbc_decrypt(key: &[u8], iv_and_ct: &[u8]) -> Result<Vec<u8>, String> {
    if iv_and_ct.len() < 32 || (iv_and_ct.len() % 16) != 0 {
        return Err("invalid AES-CBC ciphertext length".into());
    }
    let aes = AesKey::new(key)?;
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&iv_and_ct[..16]);
    let ct = &iv_and_ct[16..];
    let mut plain = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let dec = aes.decrypt_block(&block);
        for i in 0..16 {
            plain.push(dec[i] ^ prev[i]);
        }
        prev = block;
    }
    let pad = *plain.last().ok_or("empty plaintext")? as usize;
    if pad == 0 || pad > 16 || pad > plain.len() {
        return Err("invalid PKCS7 padding".into());
    }
    for &b in &plain[plain.len() - pad..] {
        if b as usize != pad {
            return Err("corrupt PKCS7 padding".into());
        }
    }
    plain.truncate(plain.len() - pad);
    Ok(plain)
}

// ============================================================================
// Fixed-width 256-bit unsigned BigUint for prime192v2 ECDSA-SHA1
// ============================================================================

/// Little-endian 4 x u64 (256-bit) unsigned integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);

    pub fn from_be_bytes_slice(bytes: &[u8]) -> Self {
        let mut padded = [0u8; 32];
        let start = if bytes.len() > 32 {
            bytes.len() - 32
        } else {
            0
        };
        let src = &bytes[start..];
        padded[32 - src.len()..].copy_from_slice(src);
        let l3 = u64::from_be_bytes([
            padded[0], padded[1], padded[2], padded[3], padded[4], padded[5], padded[6], padded[7],
        ]);
        let l2 = u64::from_be_bytes([
            padded[8], padded[9], padded[10], padded[11], padded[12], padded[13], padded[14], padded[15],
        ]);
        let l1 = u64::from_be_bytes([
            padded[16], padded[17], padded[18], padded[19], padded[20], padded[21], padded[22], padded[23],
        ]);
        let l0 = u64::from_be_bytes([
            padded[24], padded[25], padded[26], padded[27], padded[28], padded[29], padded[30], padded[31],
        ]);
        U256([l0, l1, l2, l3])
    }

    pub fn from_hex(h: &str) -> Self {
        let bytes = from_hex(h).expect("valid hex constant");
        Self::from_be_bytes_slice(&bytes)
    }

    pub fn to_be_24(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&self.0[2].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[1].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn cmp(&self, other: &U256) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
    }

    pub fn add_carry(&self, rhs: &U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (U256(out), carry != 0)
    }

    pub fn sub_borrow(&self, rhs: &U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let diff = self.0[i] as i128 - rhs.0[i] as i128 - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        (U256(out), borrow != 0)
    }

    pub fn mod_reduce(&self, m: &U256) -> U256 {
        let mut r = *self;
        while r.cmp(m) != std::cmp::Ordering::Less {
            r = r.sub_borrow(m).0;
        }
        r
    }

    pub fn add_mod(&self, rhs: &U256, m: &U256) -> U256 {
        let (sum, carry) = self.add_carry(rhs);
        if carry || sum.cmp(m) != std::cmp::Ordering::Less {
            sum.sub_borrow(m).0
        } else {
            sum
        }
    }

    pub fn sub_mod(&self, rhs: &U256, m: &U256) -> U256 {
        let (diff, borrow) = self.sub_borrow(rhs);
        if borrow {
            diff.add_carry(m).0
        } else {
            diff
        }
    }

    pub fn mul_mod(&self, rhs: &U256, m: &U256) -> U256 {
        let mut res = U256::ZERO;
        let mut base = self.mod_reduce(m);
        for i in 0..256 {
            if rhs.bit(i) {
                res = res.add_mod(&base, m);
            }
            base = base.add_mod(&base, m);
        }
        res
    }

    pub fn pow_mod(&self, exp: &U256, m: &U256) -> U256 {
        let mut res = U256::ONE;
        let mut base = self.mod_reduce(m);
        for i in 0..256 {
            if exp.bit(i) {
                res = res.mul_mod(&base, m);
            }
            base = base.mul_mod(&base, m);
        }
        res
    }

    /// Modular inverse for prime modulus `m` using Fermat's Little Theorem: a^(m-2) mod m.
    pub fn inv_mod_prime(&self, m: &U256) -> U256 {
        let two = U256([2, 0, 0, 0]);
        let exp = m.sub_borrow(&two).0;
        self.pow_mod(&exp, m)
    }
}

// prime192v2 domain parameters (OID 1.2.840.10045.3.1.2) from bep_biglybt_msgsync.rst
pub fn p192v2_p() -> U256 {
    U256::from_hex("fffffffffffffffffffffffffffffffeffffffffffffffff")
}
pub fn p192v2_a() -> U256 {
    U256::from_hex("fffffffffffffffffffffffffffffffefffffffffffffffc")
}
pub fn p192v2_b() -> U256 {
    U256::from_hex("cc22d6dfb95c6b25e49c0d6364a4e5980c393aa21668d953")
}
pub fn p192v2_gx() -> U256 {
    U256::from_hex("eea2bae7e1497842f2de7769cfe9c989c072ad696f48034a")
}
pub fn p192v2_gy() -> U256 {
    U256::from_hex("6574d11d69b6ec7a672bb82a083df2f2b0847de970b2de15")
}
pub fn p192v2_n() -> U256 {
    U256::from_hex("fffffffffffffffffffffffe5fb1a724dc80418648d8dd31")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcPoint {
    pub x: U256,
    pub y: U256,
    pub infinity: bool,
}

impl EcPoint {
    pub const INFINITY: EcPoint = EcPoint {
        x: U256::ZERO,
        y: U256::ZERO,
        infinity: true,
    };

    pub fn generator() -> Self {
        EcPoint {
            x: p192v2_gx(),
            y: p192v2_gy(),
            infinity: false,
        }
    }

    pub fn is_on_curve(&self) -> bool {
        if self.infinity {
            return true;
        }
        let p = p192v2_p();
        let a = p192v2_a();
        let b = p192v2_b();
        let lhs = self.y.mul_mod(&self.y, &p);
        let x2 = self.x.mul_mod(&self.x, &p);
        let x3 = x2.mul_mod(&self.x, &p);
        let ax = a.mul_mod(&self.x, &p);
        let rhs = x3.add_mod(&ax, &p).add_mod(&b, &p);
        lhs == rhs
    }

    pub fn add(&self, other: &EcPoint) -> EcPoint {
        if self.infinity {
            return *other;
        }
        if other.infinity {
            return *self;
        }
        let p = p192v2_p();
        let a = p192v2_a();
        if self.x == other.x {
            if self.y != other.y || self.y.is_zero() {
                return EcPoint::INFINITY;
            }
            // Double
            let three = U256([3, 0, 0, 0]);
            let two = U256([2, 0, 0, 0]);
            let num = self.x.mul_mod(&self.x, &p).mul_mod(&three, &p).add_mod(&a, &p);
            let den = self.y.mul_mod(&two, &p);
            let lam = num.mul_mod(&den.inv_mod_prime(&p), &p);
            let x3 = lam.mul_mod(&lam, &p).sub_mod(&self.x, &p).sub_mod(&self.x, &p);
            let y3 = lam.mul_mod(&self.x.sub_mod(&x3, &p), &p).sub_mod(&self.y, &p);
            return EcPoint { x: x3, y: y3, infinity: false };
        }
        let num = other.y.sub_mod(&self.y, &p);
        let den = other.x.sub_mod(&self.x, &p);
        let lam = num.mul_mod(&den.inv_mod_prime(&p), &p);
        let x3 = lam.mul_mod(&lam, &p).sub_mod(&self.x, &p).sub_mod(&other.x, &p);
        let y3 = lam.mul_mod(&self.x.sub_mod(&x3, &p), &p).sub_mod(&self.y, &p);
        EcPoint { x: x3, y: y3, infinity: false }
    }

    pub fn mul(&self, k: &U256) -> EcPoint {
        let mut res = EcPoint::INFINITY;
        let mut addend = *self;
        for i in 0..192 {
            if k.bit(i) {
                res = res.add(&addend);
            }
            addend = addend.add(&addend);
        }
        res
    }

    /// Uncompressed X9.62 public key: 0x04 || X(24) || Y(24) = 49 bytes.
    pub fn to_uncompressed(&self) -> [u8; 49] {
        let mut out = [0u8; 49];
        out[0] = 0x04;
        out[1..25].copy_from_slice(&self.x.to_be_24());
        out[25..49].copy_from_slice(&self.y.to_be_24());
        out
    }

    pub fn from_uncompressed(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 49 || bytes[0] != 0x04 {
            return Err("expected 49-byte uncompressed X9.62 pubkey".into());
        }
        let pt = EcPoint {
            x: U256::from_be_bytes_slice(&bytes[1..25]),
            y: U256::from_be_bytes_slice(&bytes[25..49]),
            infinity: false,
        };
        if !pt.is_on_curve() {
            return Err("point not on prime192v2".into());
        }
        Ok(pt)
    }
}

#[derive(Clone, Debug)]
pub struct EcKeyPair {
    pub priv_key: U256,
    pub pub_point: EcPoint,
}

impl EcKeyPair {
    pub fn generate() -> Self {
        let n = p192v2_n();
        loop {
            let b = random_bytes(24);
            let d = U256::from_be_bytes_slice(&b).mod_reduce(&n);
            if !d.is_zero() {
                let pub_point = EcPoint::generator().mul(&d);
                return Self { priv_key: d, pub_point };
            }
        }
    }

    pub fn pub_bytes(&self) -> [u8; 49] {
        self.pub_point.to_uncompressed()
    }

    /// SHA1withECDSA returning ASN.1 DER encoded signature.
    pub fn sign_sha1_der(&self, msg: &[u8]) -> Vec<u8> {
        let n = p192v2_n();
        let digest = sha1(msg);
        let z = U256::from_be_bytes_slice(&digest).mod_reduce(&n);
        let g = EcPoint::generator();
        loop {
            let kb = random_bytes(24);
            let k = U256::from_be_bytes_slice(&kb).mod_reduce(&n);
            if k.is_zero() {
                continue;
            }
            let r_pt = g.mul(&k);
            let r = r_pt.x.mod_reduce(&n);
            if r.is_zero() {
                continue;
            }
            let k_inv = k.inv_mod_prime(&n);
            let rd = r.mul_mod(&self.priv_key, &n);
            let s = k_inv.mul_mod(&z.add_mod(&rd, &n), &n);
            if s.is_zero() {
                continue;
            }
            return der_encode_sig(&r, &s);
        }
    }
}

pub fn verify_sha1_der(pub_bytes: &[u8], msg: &[u8], sig_der: &[u8]) -> bool {
    let q = match EcPoint::from_uncompressed(pub_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let (r, s) = match der_decode_sig(sig_der) {
        Ok(pair) => pair,
        Err(_) => return false,
    };
    let n = p192v2_n();
    if r.is_zero() || s.is_zero() || r.cmp(&n) != std::cmp::Ordering::Less || s.cmp(&n) != std::cmp::Ordering::Less {
        return false;
    }
    let digest = sha1(msg);
    let z = U256::from_be_bytes_slice(&digest).mod_reduce(&n);
    let w = s.inv_mod_prime(&n);
    let u1 = z.mul_mod(&w, &n);
    let u2 = r.mul_mod(&w, &n);
    let pt = EcPoint::generator().mul(&u1).add(&q.mul(&u2));
    if pt.infinity {
        return false;
    }
    pt.x.mod_reduce(&n) == r
}

fn der_encode_int(val: &U256) -> Vec<u8> {
    let full = val.to_be_24();
    let mut start = 0;
    while start < full.len() - 1 && full[start] == 0 {
        start += 1;
    }
    let mut v = Vec::with_capacity(full.len() - start + 3);
    v.push(0x02);
    let slice = &full[start..];
    if (slice[0] & 0x80) != 0 {
        v.push((slice.len() + 1) as u8);
        v.push(0x00);
    } else {
        v.push(slice.len() as u8);
    }
    v.extend_from_slice(slice);
    v
}

pub fn der_encode_sig(r: &U256, s: &U256) -> Vec<u8> {
    let ri = der_encode_int(r);
    let si = der_encode_int(s);
    let mut out = Vec::with_capacity(2 + ri.len() + si.len());
    out.push(0x30);
    out.push((ri.len() + si.len()) as u8);
    out.extend_from_slice(&ri);
    out.extend_from_slice(&si);
    out
}

pub fn der_decode_sig(der: &[u8]) -> Result<(U256, U256), String> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err("invalid DER sequence".into());
    }
    let seq_len = der[1] as usize;
    if seq_len + 2 != der.len() {
        return Err("DER length mismatch".into());
    }
    let mut pos = 2;
    if der[pos] != 0x02 {
        return Err("expected DER integer r".into());
    }
    let r_len = der[pos + 1] as usize;
    pos += 2;
    if pos + r_len > der.len() {
        return Err("truncated DER r".into());
    }
    let r = U256::from_be_bytes_slice(&der[pos..pos + r_len]);
    pos += r_len;
    if pos + 2 > der.len() || der[pos] != 0x02 {
        return Err("expected DER integer s".into());
    }
    let s_len = der[pos + 1] as usize;
    pos += 2;
    if pos + s_len != der.len() {
        return Err("truncated DER s".into());
    }
    let s = U256::from_be_bytes_slice(&der[pos..pos + s_len]);
    Ok((r, s))
}

// ============================================================================
// Channel Key Derivation (bep_biglybt_msgsync.rst)
// ============================================================================

pub const HANDLER_BASE_KEY_BYTES: [u8; 20] = [
    0xd4, 0x36, 0x93, 0x1d, 0xfa, 0x3b, 0x4c, 0xfd, 0x58, 0xc3,
    0x34, 0x93, 0xcf, 0x86, 0x6f, 0xb4, 0x50, 0x7d, 0x03, 0x4c,
];

pub const GENERAL_SECRET_RAND: [u8; 16] = [
    0x77, 0x9a, 0xb8, 0xfd, 0xe4, 0x40, 0x93, 0x8d,
    0x58, 0xad, 0xf5, 0xd4, 0xa1, 0x1b, 0xe1, 0xa8,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelKeys {
    pub dht_listen_key: [u8; 20],
    pub dht_call_key: [u8; 20],
    pub peek_xfer_key: [u8; 20],
    pub general_secret: [u8; 16],
}

pub fn derive_channel_keys(user_key: &[u8]) -> ChannelKeys {
    let h = sha1(user_key);
    let mut listen = [0u8; 20];
    for i in 0..20 {
        listen[i] = h[i] ^ HANDLER_BASE_KEY_BYTES[i];
    }
    let mut peek = listen;
    peek[1] ^= 0x01;

    let mut gs = GENERAL_SECRET_RAND;
    for (i, &b) in user_key.iter().enumerate() {
        gs[i % 16] ^= b;
    }
    let gsh = sha1(&gs);
    let mut secret = [0u8; 16];
    secret.copy_from_slice(&gsh[..16]);

    ChannelKeys {
        dht_listen_key: listen,
        dht_call_key: listen,
        peek_xfer_key: peek,
        general_secret: secret,
    }
}

// ============================================================================
// BloomFilterAddOnly (exact signed i32 wrapping hash, LSB-first bitmap)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BloomFilterAddOnly {
    pub max_bits: usize,
    pub count: usize,
    pub map: Vec<u8>,
}

impl BloomFilterAddOnly {
    pub fn new(max_bits: usize) -> Self {
        let mut m = if max_bits < 65 { 65 } else { max_bits };
        if m % 2 == 0 {
            m += 1;
        }
        Self {
            max_bits: m,
            count: 0,
            map: vec![0u8; (m + 7) / 8],
        }
    }

    fn hash_indices(&self, data: &[u8]) -> [usize; 5] {
        let mut res: i32 = 0x51f7ac81u32 as i32;
        for &b in data {
            res = res.wrapping_mul(191).wrapping_add((b & 0xff) as i32);
        }
        let v = res;
        let hashes = [
            v,
            v.wrapping_mul(v),
            v.wrapping_mul(2).wrapping_add(51),
            v.wrapping_mul(3).wrapping_add(145),
            v.wrapping_mul(5).wrapping_add(216),
        ];
        let m = self.max_bits as i32;
        let mut idxs = [0usize; 5];
        for (i, &h) in hashes.iter().enumerate() {
            // Rust `%` matches Java/C remainder semantics (preserves dividend sign).
            let r = h % m;
            let idx = if r == i32::MIN { 0 } else { r.abs() };
            idxs[i] = idx as usize;
        }
        idxs
    }

    pub fn add(&mut self, data: &[u8]) {
        for idx in self.hash_indices(data) {
            self.map[idx / 8] |= 1u8 << (idx % 8);
        }
        self.count += 1;
    }

    pub fn contains(&self, data: &[u8]) -> bool {
        for idx in self.hash_indices(data) {
            if (self.map[idx / 8] & (1u8 << (idx % 8))) == 0 {
                return false;
            }
        }
        true
    }

    pub fn to_bencode_value(&self) -> Value {
        Value::Dict(bencode::dict_from_pairs(vec![
            ("_impl", Value::str(".BloomFilterAddOnly")),
            ("_max", Value::Int(self.max_bits as i64)),
            ("_count", Value::Int(self.count as i64)),
            ("map", Value::Bytes(self.map.clone())),
        ]))
    }

    pub fn from_bencode_value(v: &Value) -> Result<Self, String> {
        let max_bits = v
            .get("_max")
            .and_then(|x| x.as_int())
            .ok_or("missing _max in bloom filter")? as usize;
        let count = v
            .get("_count")
            .and_then(|x| x.as_int())
            .unwrap_or(0) as usize;
        let map = v
            .get("map")
            .and_then(|x| x.as_bytes())
            .ok_or("missing map in bloom filter")?
            .to_vec();
        if max_bits < 65 || map.len() < (max_bits + 7) / 8 {
            return Err("invalid bloom filter dimensions".into());
        }
        Ok(Self { max_bits, count, map })
    }
}

// ============================================================================
// Gzip (RFC 1952) via system libz
// ============================================================================

#[repr(C)]
struct ZStream {
    next_in: *const u8,
    avail_in: c_uint,
    total_in: c_ulong,
    next_out: *mut u8,
    avail_out: c_uint,
    total_out: c_ulong,
    msg: *const c_char,
    state: *mut c_void,
    zalloc: *mut c_void,
    zfree: *mut c_void,
    opaque: *mut c_void,
    data_type: c_int,
    adler: c_ulong,
    reserved: c_ulong,
}

#[link(name = "z")]
extern "C" {
    fn zlibVersion() -> *const c_char;
    fn deflateInit2_(
        strm: *mut ZStream,
        level: c_int,
        method: c_int,
        window_bits: c_int,
        mem_level: c_int,
        strategy: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn deflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn deflateEnd(strm: *mut ZStream) -> c_int;
    fn inflateInit2_(
        strm: *mut ZStream,
        window_bits: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn inflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(strm: *mut ZStream) -> c_int;
}

const Z_OK: c_int = 0;
const Z_STREAM_END: c_int = 1;
const Z_FINISH: c_int = 4;
const Z_DEFLATED: c_int = 8;

pub fn gzip_compress(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; input.len() + 64 + input.len() / 16];
    let mut strm = ZStream {
        next_in: input.as_ptr(),
        avail_in: input.len() as c_uint,
        total_in: 0,
        next_out: out.as_mut_ptr(),
        avail_out: out.len() as c_uint,
        total_out: 0,
        msg: std::ptr::null(),
        state: std::ptr::null_mut(),
        zalloc: std::ptr::null_mut(),
        zfree: std::ptr::null_mut(),
        opaque: std::ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    unsafe {
        let rc = deflateInit2_(
            &mut strm,
            -1, // Z_DEFAULT_COMPRESSION
            Z_DEFLATED,
            16 + 15, // gzip wrapper
            8,
            0,
            zlibVersion(),
            std::mem::size_of::<ZStream>() as c_int,
        );
        if rc != Z_OK {
            return Err(format!("deflateInit2_ failed: {}", rc));
        }
        let rc2 = deflate(&mut strm, Z_FINISH);
        let total = strm.total_out as usize;
        deflateEnd(&mut strm);
        if rc2 != Z_STREAM_END {
            return Err(format!("deflate failed: {}", rc2));
        }
        out.truncate(total);
    }
    Ok(out)
}

pub fn gzip_decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; std::cmp::max(input.len() * 4, 256)];
    let mut strm = ZStream {
        next_in: input.as_ptr(),
        avail_in: input.len() as c_uint,
        total_in: 0,
        next_out: out.as_mut_ptr(),
        avail_out: out.len() as c_uint,
        total_out: 0,
        msg: std::ptr::null(),
        state: std::ptr::null_mut(),
        zalloc: std::ptr::null_mut(),
        zfree: std::ptr::null_mut(),
        opaque: std::ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    unsafe {
        let rc = inflateInit2_(
            &mut strm,
            16 + 15, // gzip wrapper
            zlibVersion(),
            std::mem::size_of::<ZStream>() as c_int,
        );
        if rc != Z_OK {
            return Err(format!("inflateInit2_ failed: {}", rc));
        }
        loop {
            let rc2 = inflate(&mut strm, 0);
            if rc2 == Z_STREAM_END {
                let total = strm.total_out as usize;
                inflateEnd(&mut strm);
                out.truncate(total);
                return Ok(out);
            }
            if rc2 != Z_OK {
                inflateEnd(&mut strm);
                return Err(format!("inflate failed: {}", rc2));
            }
            if strm.avail_out == 0 {
                let used = strm.total_out as usize;
                let new_len = out.len() * 2;
                if new_len > 16 * 1024 * 1024 {
                    inflateEnd(&mut strm);
                    return Err("gzip decompress exceeded 16 MiB".into());
                }
                out.resize(new_len, 0);
                strm.next_out = out.as_mut_ptr().add(used);
                strm.avail_out = (new_len - used) as c_uint;
            }
        }
    }
}

/// Convenience for building a Bencoded dictionary from string keys.
pub fn bmap(pairs: Vec<(&str, Value)>) -> BTreeMap<Vec<u8>, Value> {
    bencode::dict_from_pairs(pairs)
}
