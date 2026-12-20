package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

var testKey = []byte("abcd1efgh2ijk234lmnopq234rsrtyu7") // test data only

func TestRoundTrip(t *testing.T) {
	for _, text := range []string{"", "hello", "नमस्ते", strings.Repeat("a", 10000)} {
		enc, err := Encrypt(text, testKey)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decrypt(enc, testKey)
		if err != nil || got != text {
			t.Fatalf("got %q, %v", got, err)
		}
	}
}

func TestSameTextEncryptsDifferently(t *testing.T) {
	a, _ := Encrypt("hello", testKey)
	b, _ := Encrypt("hello", testKey)
	if a == b {
		t.Fatal("nonce was reused")
	}
}

func TestRejectsBadInput(t *testing.T) {
	enc, _ := Encrypt("hello", testKey)
	raw, _ := base64.StdEncoding.DecodeString(enc)
	raw[len(raw)-1] ^= 1
	if _, err := Decrypt(base64.StdEncoding.EncodeToString(raw), testKey); err == nil {
		t.Error("changed data was accepted")
	}
	if _, err := Decrypt(enc, []byte(strings.Repeat("x", 32))); err == nil {
		t.Error("wrong key was accepted")
	}
	if _, err := Decrypt("AAAA", testKey); err == nil {
		t.Error("short data was accepted")
	}
	if _, err := Encrypt("hello", []byte("short")); err == nil {
		t.Error("short key was accepted")
	}
	if _, err := AESGCMEncrypter("hello", testKey, []byte("short")); err == nil {
		t.Error("short iv was accepted")
	}
}

// The expected value comes from the first version of this example.
func TestKnownCiphertext(t *testing.T) {
	const plain = "This is a plain text which need to be encrypted by Java AES 256 GCM Encryption Algorithm"
	const want = "kj+cPeGVoNvI6v7iLEBbzKXotDT9AQV+XYcicvGMKSn7/yLfwZCouS4e1Cji3I9ZvMYvrPRSVxZq6sdV0IzJH5D2XloeWRajgPZ6uzOCgGbDdxEf7ywf63KYss2KQK6JrFhkG4zlbSY="
	iv := []byte("fgrtyuio21FR")
	got, err := AESGCMEncrypter(plain, testKey, iv)
	if err != nil || got != want {
		t.Fatalf("got %s, %v", got, err)
	}
	dec, err := AESGCMDecrypter(want, testKey, iv)
	if err != nil || string(dec) != plain {
		t.Fatalf("got %s, %v", dec, err)
	}
}
