# Setting up Authentik

Hearthport signs users in through an OAuth2/OpenID provider in Authentik, and
asks Authentik's API which applications each user may open. There are three
ways to create what it needs. All three end in a **draft** on
**Admin → Authentication**, which you then test and confirm.

Before you start, set `HEARTHPORT_BASE_URL` to Hearthport's public address
(for example `https://home.example.com`) and restart it. The provider's
redirect URI depends on it.

Hearthport works with Authentik 2026.8 and later (tested on 2026.8 and
2026.11). Authentik 2026.11 moved the API that lists a user's applications;
Hearthport uses whichever one your Authentik has, so nothing changes in
Authentik when you upgrade it.

## Option A: Set up with Authentik (recommended)

1. In Authentik, signed in **as a superuser** (such as `akadmin`), open
   *Directory → Tokens and App passwords*, click **New Token** and choose **intent API**
   and a short expiry (an hour is plenty). The token must belong to a
   superuser: a normal account's token, or the `hearthport-discovery` token,
   is refused before anything is changed, with a message saying so.
2. In Hearthport, open **Admin → Authentication → Set up with Authentik**, and
   enter Authentik's address and the token, plus your own Authentik
   **username** (not your email address). Optionally enter:
   - **Groups that may use Hearthport:** existing groups. Leave empty to
     create `hearthport-users`.
   - **Admin groups:** existing groups whose members become Hearthport admins.
     Leave empty to create `hearthport-admins`.

   With the default admin group, your username is added to it. With your own
   admin groups, setup doesn't change who's in them; it checks that you're in
   one and warns you if not. It also warns when nobody at all is in an admin
   group, because the test would then be refused with "Permission denied".
3. Hearthport creates or updates the signing key, the `ak_pk` scope mapping,
   the provider, the application, the groups and their bindings, and the
   discovery account with its token and role. Each step is shown with ✓ or ✗.
   The token is used for this run only and never stored.
4. Delete the token in Authentik.

Running it again is safe: objects are found by name and updated in place, and
the client secret and discovery token are kept. If a step fails, what was done
before it stays, and the next run continues from there.

## Option B: Blueprint (no token handed over)

1. In Hearthport, open **Admin → Authentication → Download a blueprint**,
   enter Authentik's address, and download `hearthport-authentik.yaml`.
   Hearthport generates the client secret and discovery token, writes them into
   the file, and saves them in the draft at the same moment.
2. In Authentik, import it under *Customization → Blueprints*, or copy it into
   the worker's `blueprints/custom/` folder.
3. **Delete the file**: it contains the secrets. Downloading it again replaces
   the secrets in the draft, so import the newest one.

The blueprint signs tokens with Authentik's built-in self-signed certificate,
because a blueprint can't generate a key.

## Option C: By hand

The rest of this guide creates the same objects by hand. Names below are
suggestions; anything works as long as Hearthport's settings match.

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
| Redirect URIs | `{BASE_URL}/auth/oidc/callback`, matching mode **Strict**, type **Authorization** |
| | `{BASE_URL}/login?signed_out=1`, matching mode **Strict**, type **Logout** (where people land after signing out) |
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
4. *Directory → Tokens and App passwords → New Token*: user
   `hearthport-discovery`, **intent API**, no expiry (or a long one). Copy the
   key.

## 6. Fill in Hearthport

Sign in as `admin` and open **Admin → Authentication → Set up by hand**:

| Field | Value |
|---|---|
| Issuer URL | the issuer from step 2 |
| Client ID / Client secret | from step 2 |
| Scopes | `openid profile email hearthport` |
| Admin groups | `hearthport-admins` |
| Authentik address | e.g. `https://auth.example.com` (defaults to the issuer's address) |
| Service-account API token | the key from step 5 |
| Hearthport's application slug | `hearthport` |

Then **Save as draft**. Nothing changes for users yet.

## Test and confirm (all options)

1. **Run the test.** You sign in through Authentik with the draft. The test
   passes when your ID token verifies, you're in an admin group, and the
   discovery token can list your apps, including Hearthport itself.
2. **Confirm.** From now on the sign-in page offers only "Sign in with
   Authentik". Existing sessions stay valid until they expire.

To call the button something your users recognise, for example "Sign in with
Cavanagh Family SSO", set a name and an icon under **Admin → Branding → Sign-in
button**.

## Break-glass access

If Authentik is down or misconfigured, set `HEARTHPORT_ENABLE_LOCAL_LOGIN=true`
and restart. The local `admin` sign-in form comes back next to the Authentik
button. Remove the variable when you're done. If you've forgotten the admin
password, see the README.
