package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// FixSecret normalizes an ECDH shared secret to 24 bytes for AES-192-CBC.
func FixSecret(secret []byte) []byte {
	const aesBytes = 24
	if len(secret) == aesBytes {
		out := make([]byte, aesBytes)
		copy(out, secret)
		return out
	}
	if len(secret) < aesBytes {
		out := make([]byte, aesBytes)
		copy(out, secret)
		return out
	}
	out := make([]byte, aesBytes)
	copy(out, secret[len(secret)-aesBytes:])
	return out
}

// EncryptAESCBC encrypts plaintext with AES-CBC-PKCS5/PKCS7 padding and
// prepends a random 16-byte IV: IV(16) || ciphertext.
// Works for both AES-128 (16B key) and AES-192 (24B key).
func EncryptAESCBC(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	out := make([]byte, aes.BlockSize+len(padded))
	iv := out[:aes.BlockSize]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(out[aes.BlockSize:], padded)
	return out, nil
}

// DecryptAESCBC decrypts IV(16) || AES-CBC-PKCS5/PKCS7(plaintext).
func DecryptAESCBC(key, data []byte) ([]byte, error) {
	if len(data) < aes.BlockSize*2 {
		return nil, errors.New("crypto: ciphertext too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := data[:aes.BlockSize]
	ct := data[aes.BlockSize:]
	if len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("crypto: ciphertext length %d not multiple of block size", len(ct))
	}
	pt := make([]byte, len(ct))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(pt, ct)
	return pkcs7Unpad(pt, aes.BlockSize)
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("crypto: invalid padded data length")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("crypto: invalid PKCS5/PKCS7 padding")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, errors.New("crypto: corrupted PKCS5/PKCS7 padding")
		}
	}
	return data[:len(data)-padLen], nil
}
