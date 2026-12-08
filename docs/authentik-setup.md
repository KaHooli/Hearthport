# Setting up Authentik by hand

Hearthport signs users in through an OAuth2/OpenID provider in Authentik, and
asks Authentik's API which applications each user may open. This guide creates
the same objects that **Set up with Authentik** will create automatically
(PLAN.md §4.2.1). Do it once, then fill in **Admin → Authentication** in
Hearthport.

Before you start, set `HEARTHPORT_BASE_URL` to Hearthport's public address
(for example `https://home.example.com`) and restart it. The redirect URI
below depends on it, and Admin → Authentication shows the exact values.

Names below are suggestions; anything works as long as Hearthport's settings
match.

## 1. Scope mapping for `ak_pk` (recommended)

*Customization → Property Mappings → Create → Scope Mapping*

- **Name:** `Hearthport: ak_pk`
- **Scope name:** `hearthport`
- **Expression:**
  ```python
  return {"ak_pk": request.user.pk}
  ```

This puts the user's Authentik ID in the ID token, so the discovery account
needs fewer permissions. Without it, Hearthport looks users up by username,
which needs `authentik_core.view_user` (step 5).

## 2. Provider

*Applications → Providers → Create → OAuth2/OpenID Provider*

| Setting | Value |
|---|---|
| Name | `hearthport` |
| Authorization flow | `default-provider-authorization-implicit-consent` |
| Client type | Confidential |
| Redirect URIs | `{BASE_URL}/auth/oidc/callback`, matching mode **Strict** |
| Post-logout redirect | `{BASE_URL}/login?signed_out=1` (if your version offers it) |
| Signing key | any certificate, e.g. a new `hearthport` one |
| Advanced → Scopes | `openid`, `profile`, `email` and `Hearthport: ak_pk` |
| Advanced → Subject mode | Based on the User's UUID |
| Advanced → Include claims in id_token | on |
| Invalidation flow | `default-provider-invalidation-flow` |

If you create the provider through the API, set `grant_types` to
`["authorization_code"]`. Since Authentik 2026.8 a provider created without it
refuses every sign-in with `invalid_request`.

Note the **Client ID**, the **Client Secret**, and the **OpenID Configuration
Issuer** (it looks like `https://auth.example.com/application/o/hearthport/`,
with a trailing slash).

## 3. Application

*Applications → Applications → Create*

- **Name:** `Hearthport`, **slug:** `hearthport`
- **Provider:** `hearthport`
- **Launch URL:** `{BASE_URL}/`

## 4. Groups and bindings

*Directory → Groups*: create `hearthport-users` and `hearthport-admins`.

Then open the application, *Policy / Group / User Bindings*, and bind both
groups. **Don't leave the application without bindings:** Authentik then lets
every user open it. Hearthport also checks at sign-in (PLAN.md §4.5) and
refuses users whose app list doesn't include it.

Add yourself to `hearthport-admins`. Members of the groups you list under
*Admin groups* in Hearthport become Hearthport admins.

## 5. Discovery account

Hearthport lists each user's applications with a service account.

1. *Directory → Users → Create Service Account*: `hearthport-discovery`. Turn
   off "Create group". Ignore the token shown afterwards: it is an app
   password, and the API rejects it.
2. *Directory → Roles → Create*: `hearthport-discovery`. Assign it these
   permissions:
   - `authentik_core.view_user_applications` (required)
   - `authentik_policies.view_policybinding` (optional, for the warning about
     apps open to everyone)
   - `authentik_core.view_user` (only if you skipped step 1)
3. Add `hearthport-discovery` to the role (*Users* tab of the role).
4. *Directory → Tokens and App passwords → Create*: user
   `hearthport-discovery`, **intent API**, no expiry (or a long one). Copy the
   key.

## 6. Fill in Hearthport

Sign in as `admin` and open **Admin → Authentication**:

| Field | Value |
|---|---|
| Issuer URL | the issuer from step 2 |
| Client ID / Client secret | from step 2 |
| Scopes | `openid profile email hearthport` |
| Admin groups | `hearthport-admins` |
| Authentik address | e.g. `https://auth.example.com` (defaults to the issuer's address) |
| Service-account API token | the key from step 5 |
| Hearthport's application slug | `hearthport` |

Then:

1. **Save as draft.** Nothing changes for users yet.
2. **Run the test.** You sign in through Authentik with the draft. The test
   passes when your ID token verifies, you're in an admin group, and the
   discovery token can list your apps, including Hearthport itself.
3. **Confirm.** From now on the sign-in page offers only "Sign in with
   Authentik". Existing sessions stay valid until they expire.

## Break-glass access

If Authentik is down or misconfigured, set `HEARTHPORT_ENABLE_LOCAL_LOGIN=true`
and restart. The local `admin` sign-in form comes back next to the Authentik
button. Remove the variable when you're done. If you've forgotten the admin
password, see the README.
