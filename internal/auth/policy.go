// Package auth holds Hearthport's authentication rules: which login methods
// are on, the bootstrap admin, local login, sessions, CSRF and rate limiting
// (PLAN.md §4).
package auth

// LoginMethods says which sign-in options the login page offers and which
// endpoints accept requests (§4.3). The server enforces it; hiding a form is
// not enough.
type LoginMethods struct {
	Local bool
	OIDC  bool
}

// Methods applies the §4.3 truth table: local login until OIDC is confirmed,
// then OIDC only, unless HEARTHPORT_ENABLE_LOCAL_LOGIN re-enables local login.
func Methods(oidcConfirmed, enableLocalLogin bool) LoginMethods {
	if !oidcConfirmed {
		return LoginMethods{Local: true}
	}
	return LoginMethods{Local: enableLocalLogin, OIDC: true}
}
