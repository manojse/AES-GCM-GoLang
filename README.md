# AES-256-GCM in Go

A short, tested example of encrypting and decrypting text with AES-256-GCM, using only Go's standard library.

GCM is authenticated encryption: it hides the text and also detects whether anyone has changed it.

## Run it

```sh
git clone https://github.com/manojse/AES-GCM-GoLang.git
cd AES-GCM-GoLang
go run .
go test ./...
```

## Use it

```go
encrypted, err := Encrypt("Hello from Go", key) // key is 32 random bytes
text, err := Decrypt(encrypted, key)
```

`Encrypt` creates a new random nonce for every message and returns `base64(nonce + ciphertext + tag)`.

### Working with another system

If the other side sends the IV separately, as many Java services do, use `AESGCMEncrypter` and `AESGCMDecrypter`. They take the IV as an argument and return `base64(ciphertext + tag)`, the same layout as Java's `AES/GCM/NoPadding` with a 128-bit tag.

## Before you use this in production

- **Never use the same key and IV for two messages.** Doing so breaks GCM's security.
- **Keep the key out of your code.** Load it from a secrets manager such as AWS KMS or Secrets Manager.
- **Use a random 32-byte key,** not a password. To start from a password, use a key derivation function such as Argon2 first.
- **Change keys regularly.** With random nonces, keep to fewer than about 4 billion messages (2^32) per key.
