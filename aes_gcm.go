// Command AES-GCM-GoLang shows AES-256-GCM encryption and decryption in Go.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
)

// NonceSize is the nonce (IV) length in bytes that GCM expects by default.
const NonceSize = 12

func main() {
	// In a real service, load the key from a secrets manager. Never hard-code it.
	key := make([]byte, 32) // 32 bytes = AES-256
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}

	encrypted, err := Encrypt("Hello from Go", key)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("encrypted:", encrypted)

	decrypted, err := Decrypt(encrypted, key)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("decrypted:", decrypted)
}

// Encrypt encrypts src with a new random nonce and returns
// base64(nonce || ciphertext || tag). Use this unless another system
// requires you to handle the nonce yourself.
func Encrypt(src string, key []byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(src), nil)), nil
}

// Decrypt reverses Encrypt. It fails if the key is wrong or the data was changed.
func Decrypt(encoded string, key []byte) (string, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	if len(data) < NonceSize {
		return "", errors.New("ciphertext is too short")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, data[:NonceSize], data[NonceSize:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// AESGCMEncrypter encrypts src with a nonce (IV) you supply and returns
// base64(ciphertext || tag). It matches Java's AES/GCM/NoPadding with a
// 128-bit tag. Never use the same key and IV for two messages.
func AESGCMEncrypter(src string, key, iv []byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	if len(iv) != NonceSize {
		return "", fmt.Errorf("iv must be %d bytes, got %d", NonceSize, len(iv))
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nil, iv, []byte(src), nil)), nil
}

// AESGCMDecrypter reverses AESGCMEncrypter.
func AESGCMDecrypter(crypt string, key, iv []byte) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(crypt)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != NonceSize {
		return nil, fmt.Errorf("iv must be %d bytes, got %d", NonceSize, len(iv))
	}
	return gcm.Open(nil, iv, ciphertext, nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("key must be 32 bytes for AES-256, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
