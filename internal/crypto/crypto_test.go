package crypto

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeyFileIsCreatedOnceAndReused(t *testing.T) {
	dir := t.TempDir()
	k1, src, err := LoadKeys("", dir)
	if err != nil || src != KeyFileGenerated {
		t.Fatalf("first load: %v %v", src, err)
	}
	st, err := os.Stat(filepath.Join(dir, KeyFileName))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", st, err)
	}
	ct, _ := k1.Encrypt([]byte("hello"), "test")
	k2, src, err := LoadKeys("", dir)
	if err != nil || src != KeyFromFile {
		t.Fatalf("second load: %v %v", src, err)
	}
	if pt, err := k2.Decrypt(ct, "test"); err != nil || string(pt) != "hello" {
		t.Fatalf("reloaded key can't decrypt: %v", err)
	}
}

func TestEnvKey(t *testing.T) {
	if _, _, err := LoadKeys("short", t.TempDir()); err == nil || !strings.Contains(err.Error(), "openssl rand") {
		t.Fatalf("short key accepted or unhelpful error: %v", err)
	}
	a, src, err := LoadKeys("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", t.TempDir())
	if err != nil || src != KeyFromEnv {
		t.Fatal(err)
	}
	b, _, _ := LoadKeys("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", t.TempDir())
	ct, _ := a.Encrypt([]byte("x"), "p")
	if _, err := b.Decrypt(ct, "p"); err != nil {
		t.Fatal("same env key should decrypt in another data dir")
	}
}

func TestEncryptBindsPurposeAndDetectsTampering(t *testing.T) {
	k, _, _ := LoadKeys("", t.TempDir())
	other, _, _ := LoadKeys("", t.TempDir())
	ct, err := k.Encrypt([]byte("secret"), "session")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Decrypt(ct, "oidc"); err != ErrDecrypt {
		t.Error("decrypted with the wrong purpose")
	}
	if _, err := other.Decrypt(ct, "session"); err != ErrDecrypt {
		t.Error("decrypted with another key")
	}
	ct[len(ct)-1] ^= 1
	if _, err := k.Decrypt(ct, "session"); err != ErrDecrypt {
		t.Error("tampered value decrypted")
	}
	if _, err := k.Decrypt(nil, "session"); err != ErrDecrypt {
		t.Error("empty value decrypted")
	}
}

func TestSign(t *testing.T) {
	k, _, _ := LoadKeys("", t.TempDir())
	sig := k.Sign("csrf", "abc")
	if !k.Verify("csrf", "abc", sig) || k.Verify("csrf", "abd", sig) || k.Verify("other", "abc", sig) {
		t.Fatal("signature checks wrong")
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("hash %q %v", h, err)
	}
	if ok, err := VerifyPassword("correct horse battery staple", h); !ok || err != nil {
		t.Fatal("right password rejected")
	}
	if ok, _ := VerifyPassword("wrong", h); ok {
		t.Fatal("wrong password accepted")
	}
	if _, err := VerifyPassword("x", "$2a$10$bcrypt"); err == nil {
		t.Fatal("foreign hash format accepted")
	}
}

func TestRandomPassword(t *testing.T) {
	p, err := RandomPassword(24)
	if err != nil || len(p) != 24 || strings.Trim(p, base62) != "" {
		t.Fatalf("%q %v", p, err)
	}
	q, _ := RandomPassword(24)
	if p == q {
		t.Fatal("two random passwords were equal")
	}
}
