package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/kahooli/hearthport/internal/crypto"
	"github.com/kahooli/hearthport/internal/store"
)

// AdminUsername is the only local account (§1 non-goals).
const AdminUsername = "admin"

// BootstrapPasswordLength is the generated password's length (§4.1).
const BootstrapPasswordLength = 24

// BootstrapOptions configure EnsureBootstrapAdmin.
type BootstrapOptions struct {
	// Reset puts a user-managed password back into the regenerate-on-boot
	// state (HEARTHPORT_RESET_ADMIN_PASSWORD or `hearthport reset-admin-password`).
	Reset bool
	// LocalLoginAvailable is false when OIDC is confirmed and the override is
	// off; the banner then says the password can't be used to sign in.
	LocalLoginAvailable bool
	// Out receives the credentials banner (stdout in production).
	Out io.Writer
	Log *slog.Logger
}

// EnsureBootstrapAdmin implements §4.1. While the admin password hasn't been
// set by a person, every call generates a new one, invalidates the previous
// one and its sessions, and prints it. It returns the password it generated,
// or "" when the password is user-managed. The plaintext only goes to Out.
func EnsureBootstrapAdmin(ctx context.Context, st store.Store, o BootstrapOptions) (string, error) {
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	u, err := st.GetLocalUser(ctx, AdminUsername)
	switch {
	case errors.Is(err, store.ErrNotFound):
		u = nil
	case err != nil:
		return "", err
	}

	if u != nil && !u.MustChange {
		if !o.Reset {
			log.Info("local admin password is user-managed; no bootstrap password generated")
			return "", nil
		}
		log.Warn("resetting the local admin password: a new one is generated on every start until it is changed in the web UI",
			"hint", "unset HEARTHPORT_RESET_ADMIN_PASSWORD once you have signed in")
		if err := st.SetMustChange(ctx, AdminUsername, true); err != nil {
			return "", err
		}
		u.MustChange = true
		if err := audit(ctx, st, "system", "local.password_reset_requested", ""); err != nil {
			return "", err
		}
	}

	password, err := crypto.RandomPassword(BootstrapPasswordLength)
	if err != nil {
		return "", err
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return "", err
	}
	if u == nil {
		if _, err := st.CreateLocalUser(ctx, AdminUsername, hash, true); err != nil {
			return "", err
		}
	} else if err := st.ResetBootstrapPassword(ctx, u.ID, AdminUsername, hash); err != nil {
		return "", err
	}
	if err := audit(ctx, st, "system", "local.bootstrap_password_generated", ""); err != nil {
		return "", err
	}
	if o.Out != nil {
		writeBanner(o.Out, password, o.LocalLoginAvailable)
	}
	return password, nil
}

func writeBanner(w io.Writer, password string, localLogin bool) {
	line := strings.Repeat("=", 64)
	fmt.Fprintf(w, "%s\n Hearthport admin credentials (temporary; regenerated on every\n restart until you log in and change the password)\n   username: %s\n   password: %s\n", line, AdminUsername, password)
	if !localLogin {
		fmt.Fprintln(w, " NOTE: OIDC is confirmed, so local login is disabled. Set\n HEARTHPORT_ENABLE_LOCAL_LOGIN=true to use this password.")
	}
	fmt.Fprintln(w, line)
}

func audit(ctx context.Context, st store.Store, actor, action, detail string) error {
	return st.AddAudit(ctx, store.AuditEntry{At: time.Now(), Actor: actor, Action: action, Detail: detail})
}

const keyCheckPlaintext = "hearthport key check v1"

// ErrWrongKey means the secret key can't read values encrypted earlier.
var ErrWrongKey = errors.New("the secret key does not match the one this database was set up with. " +
	"Encrypted settings (OIDC client secret, API tokens, sessions) can't be read. " +
	"Start Hearthport with the original HEARTHPORT_SECRET_KEY or /data/secret.key")

// CheckKey stores an encrypted check value on first start, and on later
// starts makes sure the current key can still decrypt it (§7.1).
func CheckKey(ctx context.Context, st store.Store, keys *crypto.Keys) error {
	v, err := st.GetMeta(ctx, store.MetaKeyCheck)
	if errors.Is(err, store.ErrNotFound) {
		ct, err := keys.Encrypt([]byte(keyCheckPlaintext), "meta."+store.MetaKeyCheck)
		if err != nil {
			return err
		}
		return st.SetMeta(ctx, store.MetaKeyCheck, base64.StdEncoding.EncodeToString(ct))
	}
	if err != nil {
		return err
	}
	ct, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return ErrWrongKey
	}
	pt, err := keys.Decrypt(ct, "meta."+store.MetaKeyCheck)
	if err != nil || string(pt) != keyCheckPlaintext {
		return ErrWrongKey
	}
	return nil
}
