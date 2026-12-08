package auth

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/trustelem/zxcvbn"

	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
)

// Password rules for the local admin (§4.1).
const (
	MinPasswordLength = 12
	MaxPasswordLength = 256 // argon2 cost is per byte; cap what a request can make us hash
	minStrengthScore  = 3   // zxcvbn 0-4: 3 is "safely unguessable"
)

// PasswordError is a rule violation to show to the user.
type PasswordError struct{ Msg string }

func (e *PasswordError) Error() string { return e.Msg }

// CheckNewPassword applies the change-password rules: entered twice, at least
// 12 characters, different from the current one, and strong enough.
func CheckNewPassword(newPw, confirm, current string) error {
	switch n := utf8.RuneCountInString(newPw); {
	case newPw != confirm:
		return &PasswordError{"The two new passwords don't match."}
	case n < MinPasswordLength:
		return &PasswordError{"The new password must be at least 12 characters."}
	case len(newPw) > MaxPasswordLength:
		return &PasswordError{"The new password is too long (at most 256 bytes)."}
	case newPw == current:
		return &PasswordError{"The new password must be different from the current one."}
	}
	r := zxcvbn.PasswordStrength(newPw, []string{AdminUsername, "hearthport", "authentik", "password"})
	if r.Score < minStrengthScore {
		return &PasswordError{"That password is too easy to guess. Try a longer passphrase of several unrelated words."}
	}
	return nil
}

// dummyHash is verified against when the username doesn't exist, so a login
// attempt takes the same time whether or not the account exists.
var dummyHash = func() string {
	h, err := crypto.HashPassword("hearthport-dummy-password-for-timing")
	if err != nil {
		panic(err)
	}
	return h
}()

// ErrBadCredentials is the only failure a login form ever reports.
var ErrBadCredentials = errors.New("wrong username or password")

// VerifyLocal checks a username and password against the local admin.
func VerifyLocal(ctx context.Context, st store.Store, username, password string) (*store.LocalUser, error) {
	username = strings.TrimSpace(username)
	if len(password) > MaxPasswordLength {
		password = password[:MaxPasswordLength]
	}
	u, err := st.GetLocalUser(ctx, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	hash := dummyHash
	if u != nil {
		hash = u.PasswordHash
	}
	ok, verr := crypto.VerifyPassword(password, hash)
	if u == nil || !ok {
		return nil, ErrBadCredentials
	}
	if verr != nil {
		return nil, verr
	}
	return u, nil
}
