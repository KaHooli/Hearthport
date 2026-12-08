// Package crypto holds Hearthport's key management and primitives: the
// secret key, AES-256-GCM for secrets stored in the database, HMAC for
// signed cookies, argon2id for the local admin password, and random values.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// KeyFileName is the auto-generated key's file name inside the data directory.
const KeyFileName = "secret.key"

// minKeyBytes is the least key material accepted from HEARTHPORT_SECRET_KEY.
const minKeyBytes = 32

// Keys are derived from the one secret key, so a single value protects
// everything while each use gets its own independent key.
type Keys struct {
	aead    cipher.AEAD
	signKey []byte
}

// KeySource says where the secret key came from, for the startup log.
type KeySource string

const (
	KeyFromEnv       KeySource = "HEARTHPORT_SECRET_KEY"
	KeyFromFile      KeySource = "key file"
	KeyFileGenerated KeySource = "newly generated key file"
)

// LoadKeys uses secret (HEARTHPORT_SECRET_KEY or its _FILE) when it is set,
// otherwise dataDir/secret.key, creating that file on first start.
func LoadKeys(secret, dataDir string) (*Keys, KeySource, error) {
	if secret != "" {
		master, err := parseKey(secret)
		if err != nil {
			return nil, "", fmt.Errorf("HEARTHPORT_SECRET_KEY: %w", err)
		}
		k, err := deriveKeys(master)
		return k, KeyFromEnv, err
	}
	path := filepath.Join(dataDir, KeyFileName)
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		master, err := parseKey(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", path, err)
		}
		k, err := deriveKeys(master)
		return k, KeyFromFile, err
	case errors.Is(err, os.ErrNotExist):
		master := make([]byte, 32)
		if _, err := rand.Read(master); err != nil {
			return nil, "", err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, "", fmt.Errorf("creating %s (is the data directory writable?): %w", path, err)
		}
		_, werr := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(master))
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return nil, "", werr
		}
		k, err := deriveKeys(master)
		return k, KeyFileGenerated, err
	default:
		return nil, "", err
	}
}

// parseKey accepts base64 (standard or URL, padded or not) that decodes to at
// least 32 bytes, or failing that any string of at least 32 characters.
func parseKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) >= minKeyBytes {
			return b, nil
		}
	}
	if len(s) >= minKeyBytes {
		return []byte(s), nil
	}
	return nil, fmt.Errorf("too short: use at least %d random bytes, e.g. the output of `openssl rand -base64 32`", minKeyBytes)
}

func deriveKeys(master []byte) (*Keys, error) {
	derive := func(info string) ([]byte, error) {
		out := make([]byte, 32)
		_, err := io.ReadFull(hkdf.New(sha256.New, master, nil, []byte("hearthport/"+info)), out)
		return out, err
	}
	encKey, err := derive("encryption/v1")
	if err != nil {
		return nil, err
	}
	signKey, err := derive("signing/v1")
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Keys{aead: aead, signKey: signKey}, nil
}

const encVersion = 1

// ErrDecrypt means a value couldn't be decrypted: wrong key, tampering, or a
// value bound to a different purpose.
var ErrDecrypt = errors.New("decryption failed (wrong secret key or corrupted value)")

// Encrypt seals plaintext with AES-256-GCM. aad binds the ciphertext to its
// purpose (e.g. "session" or "oidc.client_secret"), so a value copied to a
// different column won't decrypt.
func (k *Keys) Encrypt(plaintext []byte, aad string) ([]byte, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{encVersion}, nonce...)
	return k.aead.Seal(out, nonce, plaintext, []byte(aad)), nil
}

// Decrypt opens a value made by Encrypt with the same aad.
func (k *Keys) Decrypt(ciphertext []byte, aad string) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(ciphertext) < 1+ns+k.aead.Overhead() || ciphertext[0] != encVersion {
		return nil, ErrDecrypt
	}
	pt, err := k.aead.Open(nil, ciphertext[1:1+ns], ciphertext[1+ns:], []byte(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Sign returns an HMAC-SHA256 of msg under purpose, base64url encoded.
func (k *Keys) Sign(purpose, msg string) string {
	m := hmac.New(sha256.New, k.signKey)
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Verify checks a signature from Sign in constant time.
func (k *Keys) Verify(purpose, msg, sig string) bool {
	return hmac.Equal([]byte(k.Sign(purpose, msg)), []byte(sig))
}
