# Hearthport — Design & Implementation Plan

## 1. Goals

| # | Requirement | How it is met |
|---|---|---|
| G1 | Self-hosted web portal in a single Docker container | One static Go binary with embedded assets; distroless image; state in a `/data` volume |
| G2 | Login page shows basic public information | Admin-editable title, logo, Markdown message and links, rendered on the unauthenticated login page. Out of the box it shows the Hearthport mark and the tagline "Your apps, all in one place" (§2.1) |
| G3 | Sign-in via OIDC against Authentik | Authorization Code flow with PKCE, `state` and `nonce` |
| G4 | Users see only the services they can access in Authentik | Authentik's API is asked which applications the signed-in user can access (§5); the portal only ever shows those, plus custom links the user is allowed to see |
| G5 | First run: `admin` user with a password printed to stdout | A random password is printed to the container logs at startup. It is regenerated on every boot until a user logs in and is forced to change it (§4.1) |
| G6 | OIDC is configured in the web UI by admins | Admin → Authentication settings page, with a "Test & confirm" step (§4.2) |
| G7 | After OIDC is confirmed, OIDC is the only way to log in | The local login form and endpoint are disabled when a confirmed OIDC config exists… |
| G8 | …unless an env var re-enables username/password | …or when `HEARTHPORT_ENABLE_LOCAL_LOGIN=true` is set (§4.3) |
| G9 | Only users Authentik allows to use Hearthport can sign in | Authentik's policy bindings on the Hearthport application, re-checked by Hearthport at login and on every app-list refresh (§4.5) |
| G10 | Admins can share extra links in the portal | Services can also be custom links, shown to all signed-in users or only to chosen Authentik groups (§5.1) |
| G11 | Optionally use an external PostgreSQL server | Built-in SQLite by default; set `HEARTHPORT_DATABASE_URL` to use PostgreSQL instead (§7.1) |
| G12 | An easy overview of each user's services and how to use them | A dashboard home page and a left-hand category menu (TV, Movies, Books, Comics, …). Each category page shows how to **request** (e.g. Seerr) and how to **consume** (e.g. Plex), with instructions and app download links (§5.1, §5.2) |
| G13 | Live information from the services themselves | Integrations: status checks for every service, plus Seerr requests and Plex recently added (§5.3) |
| G14 | A calendar of what's coming up, also usable from phone and desktop calendar apps | A core calendar, shown only once a source is configured. Events come from calendar plugins (Sonarr and Radarr in v1) and from events admins write in Hearthport. They are filtered per user like everything else, and are published as an iCalendar feed protected by per-user keys (§5.5) |

### Non-goals (v1)
- Acting as a reverse proxy or forward-auth provider (Authentik's outposts already do this).
- Identity providers other than Authentik. The OIDC layer stays generic, but app discovery is Authentik-specific.
- Multiple local users. Only the single bootstrap `admin` account exists locally.
- Running several Hearthport replicas behind a load balancer. PostgreSQL support makes this possible later, but v1 is tested as a single instance (§7.1).

## 2. Technology choices

| Concern | Choice | Rationale |
|---|---|---|
| Backend | **Go** (stdlib `net/http` + `chi` router) | Single static binary, small image, strong OIDC libraries |
| OIDC | `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2` | Well maintained; handles discovery, JWKS and ID-token verification |
| Storage | **SQLite** (`modernc.org/sqlite`, pure Go, no CGO) by default; **PostgreSQL** (`jackc/pgx/v5`) optional | SQLite needs no separate database container. PostgreSQL suits people who already run one, e.g. alongside Authentik (§7.1) |
| Queries | `sqlc`, generating typed Go code for each database from its own query files | Compile-time checked SQL; each database can use its own syntax where they differ |
| Migrations | `pressly/goose` (embedded SQL files, one set per database) | Versioned schema upgrades on startup; supports both databases |
| UI | Server-rendered `html/template` + **htmx** + a small CSS layer (e.g. Pico.css) | No Node build step at runtime and little JavaScript; admin forms are simple |
| Password hashing | argon2id (`golang.org/x/crypto/argon2`) | Current best practice |
| Secret encryption at rest | AES-256-GCM | Protects the OIDC client secret and Authentik API token in the DB |
| Container | Multi-stage build → `gcr.io/distroless/static:nonroot` | Small image with little attack surface; runs as a non-root user |

**Decision:** Go + htmx. A SPA (Svelte or React) could be added later if the
dashboard needs richer interactivity, without changing the backend.

### 2.1 Brand and theme

The artwork in [`assets/`](../assets/README.md) is the **default branding**. Admins can replace the logo, title and tagline in Admin → Branding.

**Colours**

| Name | Hex | Used for |
|---|---|---|
| Navy | `#142531` | Dark background, light-mode text, PWA theme colour |
| Ember | `#EAB377` | Accent, active menu item, primary buttons (on dark) |
| Ivory | `#FFF6E8` | Dark-mode text, light-mode background |
| Sea glass | `#8FC8B0` | "Up" status and success |

**Themes**: the colours become CSS custom properties. Dark and light themes follow the system setting, and users can override it.
- **Dark theme**: navy background, ivory text, ember accents, sea glass for success. Ember and sea glass on navy are both about 8:1 contrast.
- **Light theme**: ivory or white background, navy text.
  - Ember (1.75:1 on ivory) and sea glass (1.9:1 on white) are too pale for text on light backgrounds, so they're used only as fills and accents there.
  - Text and links use a darker ember, chosen during implementation to reach WCAG AA contrast (4.5:1).
- Status colours are always paired with an icon or label, never colour alone.

**Which mark to use**
- On dark surfaces: `hearthport-mark.svg`
- On light surfaces: `hearthport-mark-on-light.svg`
- Where a solid background is needed: `hearthport-mark-on-dark.svg`
- In the app, use the PNG wordmark and banner, or versions with the text converted to outlines. The SVGs use live DejaVu Sans text.

## 3. Architecture

```
            ┌──────────────────────── Docker container ────────────────────────┐
 Browser ──▶│  HTTP server (:80)                                                │
            │   ├─ Public: /login, /auth/*, /static/*, /healthz                 │
            │   ├─ Feed:   /cal/{key}.ics (per-user feed key, no session)       │
            │   ├─ User:   / (dashboard), /c/{category}, /search, /widgets/*,   │
            │   │          /calendar, /img/*, /logout                           │
            │   └─ Admin:  /admin/* (branding, OIDC, catalog, dashboard,        │
            │              integrations, status)                                │
            │                                                                   │
            │  Services: SessionStore · AuthManager · AppDiscovery · Catalog ·  │
            │            Integrations · Calendar · Settings                     │
            │  Store: SQLite (/data/hearthport.db) or external PostgreSQL       │
            │  Key: HEARTHPORT_SECRET_KEY or /data/secret.key                   │
            └──────┬─────────────────────────────┬─────────────────┬────────────┘
                   │ OIDC (discovery, token,     │ REST API        │ Integrations (server-side only)
                   │ JWKS, end-session)          │ applications    │ status, Seerr, Plex, Sonarr, Radarr
                   ▼                             ▼                 ▼
            ┌──────────────────── Authentik ─────────────┐   ┌──── Your services ────┐
            └────────────────────────────────────────────┘   └───────────────────────┘
```

### Components
- **Store**: one Go interface for all persistence, with a SQLite and a PostgreSQL implementation. The rest of the code doesn't know which database is in use.
- **SessionStore**: server-side sessions in the database. The cookie holds only an opaque random ID (`HttpOnly`, `Secure`, `SameSite=Lax`). Sessions have idle and absolute timeouts.
- **AuthManager**: works out which login methods are enabled (§4), runs the local and OIDC login flows, and maps OIDC claims to roles.
- **AppDiscovery**: fetches the user's permitted applications from Authentik and caches them per user (§5).
- **Catalog**: combines those apps with the admin-defined services, categories and sections to build each user's menu, category pages and dashboard (§5.1, §5.2).
- **Integrations**: status checks and service API clients, run on the server with cached results (§5.3).
- **Calendar**: collects events from calendar plugins, filters them per user, and serves the calendar page, widget and per-user iCalendar feeds (§5.5).
- **Settings**: typed access to the settings stored in the DB, with encryption for secret fields.

## 4. Authentication model

### 4.1 Bootstrap admin (first run)

The local `admin` row has a `must_change` flag. It is `true` from creation until a person changes the password through the UI, and that is the only thing that clears it.

**On every startup, while the admin password has not been changed by a user:**
1. Create the `admin` row if it doesn't exist.
2. Generate a **new** 24-character random password (crypto/rand, base62), replace the stored argon2id hash, and set `must_change = true`. The password printed on the previous boot stops working.
3. Delete any existing sessions for the local admin, so a session opened with an old generated password can't outlive it.
4. Print a banner to **stdout**:
   ```
   ================================================================
    Hearthport admin credentials (temporary; regenerated on every
    restart until you log in and change the password)
      username: admin
      password: 7fQk2...
   ================================================================
   ```
5. The plaintext password is never written to disk or to the audit log; it only appears in the banner.

**Logging in with the generated password:**
- The login succeeds, but the session is flagged `password_change_required`. Middleware allows only `GET/POST /admin/account/password`, `POST /logout` and static assets. Every other route redirects to the change-password page (APIs and htmx requests get a 403).
- The change-password form requires the current (generated) password and the new password entered twice. The new password must be at least 12 characters, must differ from the generated one, and passes a zxcvbn-style strength check.
- On success, in one transaction: store the new hash, set `must_change = false`, write an audit-log entry, rotate the session ID and clear `password_change_required`.

**After the password has been changed by a user:**
- No password is generated or printed at startup. Instead there is one log line: `local admin password is user-managed; no bootstrap password generated`.
- Later password changes from `/admin/account` keep `must_change = false`.

**Recovery (forgotten password):**
- `HEARTHPORT_RESET_ADMIN_PASSWORD=true` sets `must_change = true` on boot (and logs a warning). The regenerate-every-boot cycle above then runs again until a user changes the password. Unset the variable afterwards.
- `docker exec hearthport hearthport reset-admin-password` does the same without a restart: it sets `must_change = true`, generates a new password and prints it.
- Both still follow §4.3. If OIDC is confirmed and `HEARTHPORT_ENABLE_LOCAL_LOGIN` is not set, the reset password can't be used to log in, and the banner says so.

**Edge cases:**
- If OIDC is confirmed and the admin password was never changed (possible only after a reset), the banner is still printed each boot, with a note that local login is disabled unless `HEARTHPORT_ENABLE_LOCAL_LOGIN=true`.
- Admins can only reach the OIDC settings after changing the password, so OIDC can't be confirmed while the bootstrap password is still in use.
- There is no env var or secret file to set the admin password up front. The only ways out of the regenerate cycle are a user changing the password in the UI, which keeps the rule simple and auditable.

### 4.2 OIDC configuration lifecycle

The OIDC config has three states: **none → draft → confirmed**.

| State | Meaning | Login options shown |
|---|---|---|
| `none` | Nothing saved | Local login only |
| `draft` | Saved but not yet proven to work | Local login only (+ "Test OIDC" button for admins) |
| `confirmed` | An admin completed a successful test login | **OIDC only** (unless the §4.3 override is set) |

Admin → Authentication offers three ways to create the draft. All three end in the same draft and the same *Test & confirm* step below. The approach follows [nextrmnl](https://github.com/DerKezorm/nextrmnl)'s Authentik button.

#### 4.2.1 "Set up with Authentik" (recommended)

The admin enters two things:
- the **Authentik address**
- a **one-time API token** from an Authentik superuser (e.g. a token with a 1-hour expiry, deleted afterwards)

They can also enter:
- their own Authentik **username**, to be added to the admin group so they can't lock themselves out
- which existing Authentik **groups** may use Hearthport (default: create `hearthport-users`)

Hearthport then makes, through the Authentik API, everything an admin would otherwise click together in a dozen forms. Each step is shown as it runs with ✓ or ✗ and Authentik's HTTP status; the first failure stops the run.

| # | Step | What Hearthport does |
|---|---|---|
| 1 | Reach | `GET /admin/version/`; shows the version and warns if it's older than the oldest tested |
| 2 | Signing key | Finds or generates the certificate `hearthport` (`/crypto/certificatekeypairs/generate/`, RSA, 10 years) |
| 3 | Scope mapping | Finds or creates `Hearthport: ak_pk` (scope `hearthport`, `return {"ak_pk": request.user.pk}`) and looks up Authentik's managed `openid`, `profile` and `email` mappings. `profile` already includes the `groups` claim |
| 4 | Provider | Finds or creates OAuth2 provider `hearthport` (§4.2.4) |
| 5 | Application | Finds or creates application `hearthport`: launch URL `{BASE_URL}/`, description "Your apps, all in one place", icon `{BASE_URL}/static/brand/icon-192.png` |
| 6 | Groups and access | Finds or creates `hearthport-users` (or uses the chosen groups) and `hearthport-admins`, binds both to the application, and adds the given username to `hearthport-admins`. **The application is never left without bindings**, because Authentik would then open it to every user (§4.5) |
| 7 | Discovery account | Finds or creates service account `hearthport-discovery`, an **API-intent** token for it, and role `hearthport-discovery` with `authentik_core.view_user_applications` and `authentik_policies.view_policybinding` (§5) |
| 8 | Fill in | Stores issuer, client ID and secret, the discovery token (encrypted), the app slug and the admin group as a **draft**, then confirms the issuer with one discovery call |

**Rules for the setup run**
- **The one-time token** is used for these calls only. It is never stored or logged, and error messages show Authentik's status code and content type, never the token.
- **Error responses aren't echoed to the browser.** The address comes from the admin and could point at any service, so the response body goes to the server log only.
- **Running it again is safe:** each object is found by its exact name or slug and updated in place (`PATCH`). Client ID, secret and tokens are kept, and a changed `{BASE_URL}` updates the redirect URI.
- **Partial runs are kept:** steps that succeeded before a failure stay in Authentik, and the next run picks them up.
- **Confirmation is still required.** The admin must still run *Test & confirm*; the setup run never switches login methods on its own.

Tested on Authentik 2026.8.3 (docs/spike/phase0.md, addendum): a real sign-in through the created provider returned `ak_pk`, `groups` and a UUID `sub`. A user outside the bound groups got Authentik's "Permission denied" page and never reached the callback. Running the setup twice changed nothing.

#### 4.2.2 Blueprint download (no token handed over)

For admins who would rather not give Hearthport a superuser token, Hearthport offers a **blueprint** (`hearthport-authentik.yaml`) that creates the same objects.
- **Generated secrets:** Hearthport generates the client ID, client secret and discovery-token key itself, writes them into the blueprint, and stores them in the draft at the same moment. After the admin imports the file, nothing needs copying back.
- **Importing:** under *Customization → Blueprints*, or by dropping the file into the worker's `blueprints/custom/` folder.
- **Contents:** the groups, the `ak_pk` scope mapping, the provider (with the preset `client_id` and `client_secret`), the application, two group bindings, the role with its permissions, the service account (`type: service_account`, `roles: [role]`) and its API token (`key:` preset).
- **Signing key:** Authentik's default self-signed certificate, because a blueprint can't generate one.
- **The file contains secrets.** It is downloaded once, shown with a warning to delete it after importing, and never kept by Hearthport.
- **Tested:** imported through `POST /api/v3/managed/blueprints/import/` on Authentik 2026.8.3. Signing in with the preset client secret worked, and the preset token listed apps for a given user.

#### 4.2.3 Manual setup

The original form, for other setups or for admins who prefer to do it by hand. Admin → Authentication page fields:
- Issuer URL (e.g. `https://auth.example.com/application/o/hearthport/`), fetched via `.well-known/openid-configuration`
- Client ID, client secret (encrypted at rest)
- Scopes (default `openid profile email hearthport`). Authentik's `profile` scope carries `groups`, and `hearthport` carries `ak_pk` when that mapping exists (see §5)
- Claim mappings: username (`preferred_username`), display name (`name`), email, groups (`groups`)
- **Admin group(s)**: Authentik group names whose members become Hearthport admins (e.g. `hearthport-admins`)
- Authentik API settings for app discovery (§5): base URL, service-account API token (encrypted)
- Hearthport's application slug in Authentik (default `hearthport`), used for the access check in §4.5
- Read-only: the redirect URI to paste into Authentik (`{BASE_URL}/auth/oidc/callback`)
- A link to `docs/authentik-setup.md`, which walks through the same objects as §4.2.1 by hand

#### 4.2.4 Provider settings (all three ways)

- **Client type:** `confidential`.
- **`grant_types: [authorization_code]`.** Since Authentik 2026.8, a provider created through the API without `grant_types` gets an empty list, and every sign-in is refused with `invalid_request`. This was reproduced in Phase 0. Hearthport keeps no refresh tokens, so it needs no other grant.
- **Redirect URI:** `{BASE_URL}/auth/oidc/callback`, strict matching.
- **Flows:** `default-provider-authorization-implicit-consent`, falling back to the first authorization flow, and `default-provider-invalidation-flow`.
- **`sub_mode: user_uuid`**, a stable ID that the users API can also filter by.
- **`include_claims_in_id_token: true`.**
- **Property mappings:** managed `openid`, `profile` and `email`, plus `Hearthport: ak_pk`.
- **`email_verified` is ignored:** Authentik's managed email mapping returns `false` since 2025.10. Hearthport identifies users by `sub`, not email, so this doesn't matter; email is used only for matching to Seerr or Plex.


**Test & confirm flow** (stops admins locking themselves out):
1. The admin clicks *Test & confirm*. Hearthport runs discovery and shows any errors inline.
2. The browser is sent through a real OIDC login using the draft settings.
3. On callback Hearthport verifies the ID token, extracts the claims, and checks that the authenticated user **matches an admin group**. It also checks that the Authentik API service-account token can list applications for that user, and that the Hearthport application itself is in that list (§4.5).
4. The results page shows the received claims, the role that would be assigned, and the number of apps discovered.
5. Only if every check passes can the admin click **Confirm**. The state becomes `confirmed` and local login is switched off from then on (existing sessions stay valid until they expire).
6. Editing a confirmed config saves it as a new draft. The confirmed config stays active until the new draft is itself tested and confirmed.

### 4.3 Local-login override

| Env var | Effect |
|---|---|
| `HEARTHPORT_ENABLE_LOCAL_LOGIN=true` | The local `admin` username/password form is available **in addition to** OIDC even when OIDC is confirmed. This is the break-glass path, e.g. if Authentik is down or misconfigured. |

Rules:
- The decision is made on the **server** (`POST /auth/local` returns 404 when local login is disabled). Hiding the form in the UI is not enough.
- When the override is active, a warning banner is shown to admins and logged at startup.
- Local login is rate limited per IP and username, with exponential backoff and lockout.

Login-method truth table:

| OIDC confirmed? | `HEARTHPORT_ENABLE_LOCAL_LOGIN` | Login page offers |
|---|---|---|
| No | any | Username/password |
| Yes | unset/false | "Sign in with Authentik" only |
| Yes | true | Both |

### 4.4 OIDC login flow
- Authorization Code + **PKCE (S256)**, random `state` and `nonce` stored in a short-lived signed pre-auth cookie.
- ID token is verified (issuer, audience, expiry, nonce, signature via JWKS).
- Roles: `admin` if any configured admin group is in the `groups` claim, otherwise `user`. Roles are re-evaluated on every login and never stored permanently.
- Session stores: subject, username, display name, email, groups, role, and the Authentik user `pk`. User access/refresh tokens are not kept after login.
- **Logout**: destroys the local session, then redirects to Authentik's `end_session_endpoint` with `id_token_hint` and `post_logout_redirect_uri`. Authentik (2026.8) honours that URI only when it is registered on the provider as a redirect URI of type `logout`; setup and the blueprint register `{BASE_URL}/login?signed_out=1` that way, and the CI Authentik test checks the user lands back there.
- Optional (v1.1): back-channel logout endpoint.

### 4.5 Who can sign in

Any Authentik user whose access to the Hearthport application is allowed in Authentik can sign in. Hearthport has no user list of its own.

- **Main gate, in Authentik:** the admin binds users, groups or policies to the Hearthport application in Authentik. Authentik refuses the authorization request for anyone else, so they never reach Hearthport's callback.
- **Second check, in Hearthport:** at the OIDC callback, Hearthport fetches the user's permitted applications (§5). If the Hearthport application slug is not in the list, it shows a "you don't have access" page and creates no session. This catches mistakes such as the Hearthport application having no bindings at all, which Authentik treats as "allow everyone".
- **Warning about open apps:** Authentik lets every user open an app with no bindings (its `core_default_app_access` flag, on by default). If the service account can read bindings, the admin status page lists such apps, so they aren't exposed to everyone by accident.
- **Revocation:** on each app-list refresh (cache TTL, §5), if Hearthport's own slug has disappeared from the user's list, the session is ended and the user is sent to `/login`.
- `admin` vs `user` role is decided separately by the admin group(s) (§4.4). Access to Hearthport doesn't depend on group names configured in Hearthport.

## 5. App discovery: "only show apps the user can access"

Authentik already knows which applications a user may access: it evaluates each
application's policy/group/user bindings. Its own *My applications* page uses
`GET /api/v3/core/applications/`, which returns only the apps the requesting
user can access. Hearthport reuses that decision instead of copying policies.

**Decision: service-account token.**
- The admin creates an Authentik service account, then an **API-intent token** for it under *Directory → Tokens and App passwords*. The token shown when the service account is created is an app password, which the API rejects.
- The service account gets a role (e.g. `hearthport-discovery`) with these permissions:
  - **`authentik_core.view_user_applications`**, required for `for_user`. Without it Authentik answers `400 "User not found"`; Hearthport's setup check explains this.
  - **`authentik_core.view_user`**, only needed if the user's pk comes from a username lookup (see below).
  - Optionally **`authentik_policies.view_policybinding`**, so Hearthport can warn about apps with no bindings (§4.5).
- Hearthport calls `GET /api/v3/core/applications/?for_user=<pk>&page_size=100`, where `<pk>` is the Authentik user ID. Authentik pages the list **before** filtering it per user, so a page can be short or empty while more follow. Hearthport follows `pagination.next` until it is 0 and ignores `count`, which is the total of all apps.
- **Finding the user's pk:** setup (§4.2.1, §4.2.2) creates a scope mapping that adds an `ak_pk` claim (`return {"ak_pk": request.user.pk}`), so no user lookup and no `view_user` permission is needed. This was confirmed with a real sign-in. If the claim is missing (manual setup without the mapping), Hearthport looks the pk up with `GET /api/v3/core/users/?username=<preferred_username>` at login, which needs `view_user`. Either way the pk is stored in the session.
- **Never use `check_access`:** `/core/applications/<slug>/check_access/` only honours `for_user` for superuser tokens. For any other token it silently checks the token's own account.
- User tokens never get API access, and the behaviour is the same for every user.
- Not planned for v1: using the user's own token (via Authentik's `goauthentik.io/api` scope). It would give the portal API access as each user, which is too powerful for Authentik admins.

> **Phase 0 result:** confirmed on Authentik 2026.8.3. `for_user` matches each user's group bindings exactly. See [docs/spike/phase0.md](spike/phase0.md).

Handling the results:
- Fields used:
  - `name`, `slug`, `group`, `meta_description`, `meta_publisher`, `open_in_new_tab`
  - `launch_url`: already resolved from `meta_launch_url` or the provider; empty when there isn't one
  - `meta_icon_url`, and `meta_icon_themed_urls` for light and dark icons
  - `meta_hide`: an app the admin hid in Authentik isn't shown
- Apps with no launch URL are skipped. The Hearthport app itself is hidden, but its presence is used for the access check (§4.5).
- Icons: relative `meta_icon` paths are resolved against the Authentik base URL. Optionally Hearthport proxies and caches icons so the browser never calls Authentik's API directly.
- **Cache**: per-user, in memory, TTL 60s (configurable), cleared on login. A "refresh" button bypasses it.
- **Failure mode**: if Authentik is unreachable, show the last cached list with a stale badge. If there is no cache, show an error. Never fall back to showing all apps.

### 5.1 Catalog: services, categories and sections

Authentik decides *which* apps a user can access. The catalog decides *how they are presented*: which category they belong to, what each one is for, and how to use it. Admins manage everything below at `/admin/catalog`. The catalog can only arrange and describe services; it can never grant access to an Authentik app the user wasn't given.

```
Category: Books                     (left menu item)
 ├─ Section: Request        [request]   → Seerr        "Search for the book and click Request"
 ├─ Section: Read eBooks    [consume]   → Kavita, Calibre-Web
 └─ Section: Listen         [consume]   → Audiobookshelf
Category: TV
 ├─ Section: Request        [request]   → Seerr        "Search for the show, then Request"
 └─ Section: Watch          [consume]   → Plex
```

**Service**: one entry per thing a user can use (Plex, Seerr, Kavita, a wiki, …).
- **Source**: either an **Authentik app** (by slug; visible only if Authentik returns it for the user, §5) or a **custom link** (not in Authentik; visible to all signed-in users or only to selected Authentik groups, matched against the `groups` claim).
- **Fields**: name, icon (upload, image URL or built-in icon name), short description, launch URL (defaults to Authentik's launch URL), open-in-new-tab.
- **How to access**:
  - Markdown instructions, e.g. "Accept the Plex invite email first, then sign in with your Plex account".
  - A list of app links, each with a platform (iOS, Android, Apple TV, Android TV, Roku, Windows, macOS, Linux, Web, Other) and a store or download URL.
- **Integration** (optional, §5.3).

**Category**: name, slug, icon, sort order, optional Markdown intro. A category is shown in the left menu only if the user can access at least one service placed in it.

**Section**: belongs to one category.
- Has a title (e.g. "Request", "Watch", "Read eBooks", "Listen to Audiobooks") and a sort order.
- Has a type: `request`, `consume` or `other`. The type sets the section's icon and default order (request first); the title is free text.
- A section with no services the user can access is hidden.

**Placement**: puts a service into a section, with an optional category-specific note and a sort order.
- **One service can be placed in many sections and categories**, e.g. Plex under TV › Watch and Movies › Watch, or Seerr under the Request section of TV, Movies and Books.

**"Other" category**: automatic and not editable. It holds every Authentik app the user can access that isn't placed anywhere, so nothing the user can use is ever invisible. It's hidden when empty. The admin catalog page lists unplaced Authentik apps so they are easy to sort.

**Starter template**: on an empty catalog, the admin can apply a "Media server" preset. It creates these categories, which the admin can then rename, delete or attach services to:

| Category | Sections |
|---|---|
| TV | Request, Watch |
| Movies | Request, Watch |
| Music | Request, Listen |
| Books | Request, Read eBooks, Listen to Audiobooks |
| Comics | Request, Read |

**Validation**:
- Only `http://` and `https://` URLs are accepted for launch, app and custom links (no `javascript:` or `data:`).
- Names are escaped as plain text. Markdown is rendered and then sanitised (§9).
- Icon uploads follow the logo upload rules.

**Failure behaviour**: if Authentik is unreachable and there's no cached app list, the portal shows an error instead of the menu, because the §4.5 access check can't run. Custom links are not shown on their own in that case.

**Admin UI** (`/admin/catalog`):
- Tabs for Services, Categories (with their sections) and Unplaced apps.
- Drag or up/down reordering.
- A "preview as user/group" view that shows the menu and pages a given group would see.

### 5.2 Portal layout and dashboard

**Layout** (every signed-in page):

```
┌───────────────┬──────────────────────────────────────────────────────┐
│ [logo] Hearth │  Search (/)                        Favs   user v     │
├───────────────┼──────────────────────────────────────────────────────┤
│ > Home        │                                                      │
│   TV          │   page content                                       │
│   Movies      │                                                      │
│   Books       │                                                      │
│   Comics      │                                                      │
│   Other       │                                                      │
│───────────────│                                                      │
│   Admin       │                                                      │
└───────────────┴──────────────────────────────────────────────────────┘
```

- A left vertical tab menu: Home, Calendar (only when configured, §5.5), then the user's categories in admin order, then Other, then Admin (admins only). The current page is highlighted.
- The menu header shows the logo: by default the Hearthport mark, in the variant for the current theme (§2.1).
- On narrow or mobile screens the menu collapses into a slide-out drawer opened from a menu button.
- `/` opens a search across every service the user can see, by name and description.
- Light and dark mode, and full keyboard navigation.

**Category page** (`/c/{slug}`):
- The category intro, then each section in order, with the section type's icon and title.
- Each service appears as a card with:
  - icon, name, short description and the category-specific note
  - an **Open** button (launch URL) and a status dot (§5.3)
  - **Get the app** buttons, one per platform link
  - an expandable **How to use** panel with the Markdown instructions
  - a ☆ button to add or remove it from favourites
  - integration widgets where configured, e.g. "Recently added to TV" from Plex

**Dashboard** (`/`, the home page after login), top to bottom:
1. **Getting started guide**: admin-written Markdown for new users, e.g. accepting invites and installing apps. Each user can dismiss it. When the admin publishes a new version, it's shown again to everyone.
2. **Announcements**: admin-written Markdown posts, newest first.
   - Each has an optional start and end date, so posts appear and expire automatically.
   - Each can be targeted at all users or only at selected Authentik groups.
3. **Favourites**: the services this user has starred, as compact one-click launch tiles. If empty, it explains how to star a service.
4. **Your services**: one overview card per category the user can access. Each card shows the category's sections with their services' icons, a quick **Request** button (the first request service) and an **Open** button (the first consume service), and links to the category page.
5. **Live widgets** (§5.3): "Your requests" (Seerr), "Recently added" (Plex), "Upcoming" (calendar, §5.5, only when configured), and a service status summary.

**Per-user data**: favourites and the dismissed guide version are stored against the user's Authentik `sub` in a small `users` table. This is created on first login and holds no passwords.

### 5.3 Integrations (v1)

Integrations add live information from the services themselves.

**Framework**
- A Go `Integration` interface, with one package per integration type:
  - `Type()`
  - `Validate(config)`
  - `Test(ctx)`
  - `Status(ctx)`
  - optional `Widgets(ctx, user)`
  - optional `CalendarEvents(ctx, from, to)`, which makes the integration a calendar plugin (§5.5)
- Configured per service at `/admin/integrations`: type, base URL, API key or token (encrypted at rest, write-only in the UI) and type-specific settings. A **Test connection** button checks the settings.
- **Every call is made by the Hearthport server.** API keys and tokens never reach the browser. Images such as posters and covers are fetched through `/img/*`, which is proxied, size-limited and cached.
- Widgets are htmx fragments (`/widgets/*`) loaded after the page renders, so a slow or unavailable service never blocks the dashboard or a category page. They show "unavailable" when the service can't be reached.
- Results are cached on the server: status for 60s, lists for 5 minutes (both configurable). Lists are cached per user when they depend on the user.

**Status checks (any service)**
- A background checker requests each service's URL (or a configured health path) every `HEARTHPORT_STATUS_INTERVAL`, and compares the HTTP status against the accepted codes (default 200–399).
- Shown as a green/amber/red dot on service cards, plus a status summary widget on the dashboard.
- Users only see status for services they can access.

**Seerr (Overseerr / Jellyseerr / Seerr)**
- The user is matched to a Seerr user by email (default) or username. The match is cached.
  - Seerr's `?q=` search is a substring search, so only an **exact, case-insensitive** match counts. Zero or several matches mean "not linked".
  - Users Seerr imported from Jellyfin have their username as their email until they set one, so username matching is the fallback for them.
- Every call for a user sends the API key **and `X-API-User: <seerr id>`**. Seerr then acts as that user and refuses to return anyone else's requests, even if Hearthport has a bug.
- Request results contain only TMDB IDs. Titles and posters come from Seerr's `/movie/{id}` and `/tv/{id}`, cached for a day. A request still shows if that lookup fails.
- **The request list can be slow.** Seerr checks Radarr and Sonarr while building it, and on the target server it didn't answer within 15 seconds (docs/spike/phase0.md). So the "Your requests" widget:
  - gets its own, longer timeout (`HEARTHPORT_SEERR_TIMEOUT`, default 60s) instead of the general integration timeout
  - is refreshed in the background, so a user's page always shows the last cached list (marked with when it was fetched) and never waits on Seerr
  - shows "Seerr is slow to respond" rather than an error when a refresh times out
- **"Your requests" widget**: the user's recent requests with their title, poster and status (pending, approved, available, declined), each linking to the item in Seerr.
- Only the matched user's own requests are shown. If there's no match, the widget explains that the user needs to sign in to Seerr first.

**Plex**
- **"Recently added" widget** per library section, using the Plex server token. The admin maps Plex library sections to Hearthport categories.
- **Per-user library access:** the Plex server API doesn't say which libraries are shared with each user. Two other sources do, and Hearthport uses the first that works:
  1. plex.tv `GET /api/servers/<machineIdentifier>/shared_servers` with the owner's token: one `SharedServer` per user with `Section shared="1"` entries. Each user's access token in that response is ignored and never stored.
  2. Tautulli `cmd=get_users`, which returns `shared_libraries` for each user. This needs a Tautulli integration.

  The Hearthport user is matched to the Plex user by **email first, then username, then Plex user ID**. On the target server, 4 of 15 shared users had neither a username nor an email in `shared_servers` (likely Plex Home members). They can only be matched through their Plex user ID, which Tautulli also reports with its users.
- **Fallback:** if neither source works, each mapped section has its own visibility setting (all users or selected Authentik groups), which the admin sets to match their Plex sharing.
- **Confirmed on the target server (2026-11-25):** plex.tv returned per-user sections for all 15 shared users, and Tautulli 2.19.1 returned `shared_libraries` for 21 of 22 users. plex.tv is the primary source and Tautulli the fallback (docs/spike/phase0.md).

**Sonarr and Radarr**: calendar plugins only in v1. They add upcoming episodes and movie releases to the calendar (§5.5), and get a status dot like any other service.

**Later (v1.x)**: Jellyfin, Audiobookshelf, Kavita, Komga and Tautulli, built on the same interface, plus Lidarr and Readarr as calendar plugins.
- **Jellyfin design note** (from Phase 0, confirmed on Jellyfin 12.1.0):
  - Match users by username, with email as an alternative.
  - `GET /Items/Latest?userId=<id>` with a single API key returns only items from libraries that user can access.
  - The admin maps Jellyfin libraries to categories.

**Safety**
- Only admins can set integration URLs.
- Outbound requests have a timeout (`HEARTHPORT_INTEGRATION_TIMEOUT`) and a response size limit, verify TLS (custom CA supported), and don't follow redirects to a different host.
- The image proxy only fetches from a configured integration's host.

### 5.4 Progressive Web App (post-v1)

In a later release (v1.1), Hearthport will be installable as a PWA, so it can live on a phone's home screen or a desktop dock like a native app.

**What it adds**
- **Web app manifest** at `/manifest.webmanifest`, generated from the branding settings. `assets/site.webmanifest` is a reference only.
  - site name and short name, theme and background colours
  - icons: by default the bundled `icon-192.png`, `icon-512.png` and `icon-maskable-192/512.png`, plus `apple-touch-icon.png`; if the admin uploads a logo, icons in these sizes are generated from it instead
  - theme and background colour `#142531` by default
  - `display: standalone` and `start_url: /`
  - app shortcuts to the user's first few categories
- **Service worker** (`/sw.js`), with different caching rules for different content:
  - Static assets (CSS, JS, icons, fonts) are cached ahead of time and versioned with the release, so the app shell loads instantly.
  - Pages use network-first, with an offline page ("You're offline; your services need a connection") when the network fails.
  - **Personal data is not cached** by default: dashboard, category pages, widgets and proxied images. The one exception is an optional "show last dashboard while offline" setting, which is off by default.
  - Logout sends `Clear-Site-Data: "cache", "storage"`, so nothing personal stays on a shared device.
- **Install prompt**: an "Install Hearthport" button on the dashboard where the browser supports it, and short instructions for iOS ("Share → Add to Home Screen").
- **Opening services from the installed app**: service links open in the system browser, or in the service's native app where the admin has set a deep link (e.g. Plex). This way the user isn't stuck inside the Hearthport window.

**Things to test**
- **Sign-in from an installed app:** Authentik is on a different domain, and on iOS a standalone app can open other domains in a separate in-app browser with its own cookies. That can break the OIDC redirect back to Hearthport.
  - The login flow must stay a top-level navigation in the same window.
  - It needs testing on iOS Safari, Android Chrome and desktop Chrome/Edge.
  - If needed, add an optional longer "remember this device" session for installed apps, to reduce how often users have to sign in.
- **Updates:** a new release's service worker takes over on the next launch, and shows a small "Updated, reload" notice.

**Maybe later**: web push notifications (e.g. "Your requested show is now available" from Seerr). These would need VAPID keys, per-user push subscriptions in the database, and user opt-in.

**Groundwork in v1** (so the PWA is a small change later):
- no inline scripts (already required by the CSP)
- static assets fingerprinted and served with long cache headers
- a fully responsive layout (§5.2)
- default favicon (`favicon.svg`, `favicon.ico` with 16/32/48 px) and Apple touch icon already linked from every page
- icons stored in the database at full size, so they can be resized

### 5.5 Calendar

A calendar is a core part of Hearthport. It shows what is coming up: new TV episodes and movie releases in the services a user can access, and events written by admins. Each user can also subscribe to it from the calendar app on their phone or computer.

**Core and plugins**
- **The core** owns everything that is the same for every source:
  - the event model and the per-user filtering
  - the calendar page and dashboard widget
  - the iCalendar feed and its keys
  - caching
- **Calendar plugins** only supply events. A plugin is an integration type (§5.3) that also implements `CalendarSource`:
  ```go
  type CalendarSource interface {
      CalendarEvents(ctx context.Context, from, to time.Time) ([]calendar.Event, error)
  }
  ```
- **Plugins are compiled in.** Each one is its own Go package (`internal/integrations/sonarr/`, `radarr/`, …) that registers itself in the integration registry. Hearthport is a single static binary, so plugins can't be loaded at run time; a new one ships in a release.
- **`calendar.Event`** has:
  - a stable `UID`, the `ServiceID` and an optional remote library key, which is mapped to a category
  - `Title`, and a `Subtitle` (e.g. "S02E05 · Episode name")
  - `Start`, `End` and `AllDay`
  - `Kind` (episode, in cinemas, digital release, physical release, …)
  - `Status` (downloaded, missing or not yet aired)
  - `URL`, a link to the item in the service
- **Fetched once for everyone:** events are read server-wide with the integration's admin key, cached for `HEARTHPORT_CALENDAR_CACHE_TTL` (default 15 minutes), and then filtered per user. Adding users doesn't add calls to Sonarr or Radarr.

**Shown only when configured**
- The calendar is shown only when at least one source is switched on:
  - an integration with calendar events switched on, at `/admin/integrations`, or
  - the built-in **Hearthport events** source, at `/admin/calendar` (see below).
- Each user sees it only if they can see at least one switched-on source: a plugin whose service they can access, or the built-in source.
- Otherwise there is no Calendar menu item, no "Upcoming" widget and no Subscribe page, and `/calendar*` and `/cal/*` return 404.

**Who sees which events** (the same rules as the rest of the portal)
- A plugin event is shown only to users who can see its service: an Authentik app returned by `for_user` (§5), or a custom link through its groups (§5.1).
- **Category mapping** (optional, per integration) uses `integration_mappings`, as for Plex libraries (§5.3):
  - Sonarr root folder or tag → category, e.g. `/media/tv` → TV, `/media/anime` → Anime
  - Radarr root folder or tag → category, e.g. `/media/movies` → Movies, tag `kids` → Kids
  - Each mapping can be limited to selected Authentik groups. Unmapped items take the service's own visibility.
- **User choices:** each user can choose which sources and categories to include. The same choice applies to the page, the widget and their feeds.

**Built-in source: Hearthport events**

Admins can write their own events, such as maintenance windows, a movie night or a new service launch. This source is part of the core, not a plugin. It needs no integration or service, and it implements the same `CalendarSource` interface, reading from the database.

- **Turning it on:** a switch at `/admin/calendar`, off by default, stored as `calendar.events_enabled` in `settings`. Switching it off hides the source's events but keeps them.
- **Event fields:**
  - title (plain text)
  - Markdown description, sanitised (§9)
  - optional location, and an optional `http(s)` link
  - start and end, or all day
  - an IANA time zone (default: the admin's browser zone when the event is created)
  - optional category, for colour and the user's category filter
- **Repeats:** none, daily, weekly (on chosen weekdays), monthly or yearly.
  - Each has an interval, and an end that is never, an end date or a number of times.
  - They are stored as an RRULE subset (`FREQ`, `INTERVAL`, `BYDAY`, `UNTIL`, `COUNT`).
  - Single occurrences can be cancelled or moved, using an exceptions list.
  - Occurrences are worked out in the event's own time zone, so a weekly 8 pm event stays at 8 pm across daylight-saving changes.
- **Who sees it:** all signed-in users, or only selected Authentik groups (matched against the `groups` claim), as with announcements (§5.2).
- **On the page:** the events show a distinct "Hearthport" icon and label. Clicking one opens its details (`GET /calendar/events/{id}`, visibility checked).
- **In the feed:**
  - Repeating events are expanded on the server, over the feed window, into single occurrences in UTC. Their UIDs are `hp-event-{id}-{yyyymmdd}@{host}`.
  - Because of this, every calendar app shows the right times and cancellations without needing `VTIMEZONE` data or `EXDATE` support.
  - `DESCRIPTION` is the Markdown as plain text, never HTML. `LOCATION` and `URL` are filled in when set.
  - Editing an event increments its `SEQUENCE`. A deleted event disappears from the next feed response.
- **User choices:** "Hearthport events" can be included or excluded like any other source.
- **Admin UI (`/admin/calendar`):**
  - the on/off switch
  - upcoming and past events, with create, edit, duplicate and delete
  - a "who will see this" preview by group
  - Changes are audit-logged.

**First plugins (v1)**

| Plugin | API call | Events |
|---|---|---|
| Sonarr | `GET /api/v3/calendar?start=&end=&includeSeries=true&unmonitored=false` | One timed event per episode at `airDateUtc`, lasting the series runtime. Title: the series name; subtitle: `SxxEyy · episode title` |
| Radarr | `GET /api/v3/calendar?start=&end=&unmonitored=false` | Up to three all-day events per movie, for `inCinemas`, `digitalRelease` and `physicalRelease`. The admin can switch each type off |

- Both plugins use `X-Api-Key`, following the integration safety rules (§5.3).
- Root folders and tags for the mapping UI come from `/api/v3/rootfolder` and `/api/v3/tag`.
- The probe checks both APIs against real servers (`HP_SONARR_*`, `HP_RADARR_*`; see docs/spike/phase0.md).
- **Later**: Lidarr (album releases), Readarr (book releases) and a generic ICS import, for an existing shared calendar.

**Calendar page and widget**
- `/calendar` shows an agenda view by default and a month view, rendered on the server and paged with htmx (no inline scripts).
- Events are coloured by category, and always show an icon and a label as well (§2.1). Times are shown in the browser's time zone.
- The dashboard's **Upcoming** widget (`/widgets/calendar`) shows the next 7 days.
- There are no posters in v1. If they're added later, they go through the `/img/*` proxy.

**Calendar feed (subscribe from a phone or computer)**
- **Feed URL:** `GET /cal/{key}.ics`.
  - `/calendar/subscribe` offers it as a `webcal://` link (one tap on iOS and macOS), as a QR code, and as an `https://` URL for Google Calendar and Outlook.
  - The key is in the path because calendar apps can't send headers or sign in.
- **Feed keys:**
  - Each user creates their own keys, one per device, e.g. "iPhone" or "Work laptop".
  - A key is 32 random bytes in base64url with an `hpcal_` prefix. Only its SHA-256 hash is stored, and the full URL is shown **once**, when it's created.
  - The Subscribe page lists the user's keys with their names, creation time and last use, with **Revoke** and **Regenerate** buttons.
  - Admins can see and revoke any user's keys at `/admin`.
  - Creating, revoking and regenerating keys is audit-logged.
- **How a feed request is authorised** (there is no session):
  1. Hash the key and look it up. Revoked and unknown keys get a `404`.
  2. Load the user from `users`: their Authentik `pk` and the groups from their last login. Login keeps these up to date.
  3. Re-check that the user may still use Hearthport, with `for_user` and the §5 cache. If the Hearthport app has gone from the user's list, return `404` and revoke all of that user's keys, as §4.5 does with sessions.
  4. Build the user's filtered events, exactly as for the page.
  5. If Authentik is unreachable, serve the last feed built for that key if there is one, otherwise `503`. Never fall back to unfiltered events.
- **Idle expiry:** keys stop working when the user hasn't signed in to the portal for `HEARTHPORT_CALENDAR_FEED_MAX_IDLE` (default `90d`). Feeds then can't outlive someone who has left, even if their Authentik binding was never removed. Signing in again revives them.
- **Feed content:**
  - RFC 5545, covering 30 days back to 120 days ahead.
  - Stable UIDs `{integration-id}-{remote-id}-{kind}@{host}`, so calendar apps update events rather than duplicate them.
  - `X-WR-CALNAME` taken from the branding title, plus `REFRESH-INTERVAL;VALUE=DURATION:PT1H` and `X-PUBLISHED-TTL:PT1H`.
  - Times are in UTC, and all-day events use `VALUE=DATE`.
  - Responses send an `ETag`, answer `If-None-Match` with `304`, and use `Cache-Control: private`.
  - Events link to the service's page for the item. A feed never contains API keys or `/img/*` URLs, which need a session.
- **Hardening:**
  - Feed requests are rate limited per key and per IP.
  - Keys are redacted from access logs (`/cal/hpcal_…redacted.ics`).
  - Feed responses send `Referrer-Policy: no-referrer`.

## 6. UI / pages

| Route | Access | Purpose |
|---|---|---|
| `GET /login` | Public | Branding + info message; OIDC button and/or local form per §4.3 |
| `POST /auth/local` | Public (only if enabled) | Local admin login |
| `GET /auth/oidc/start` | Public | Begin OIDC flow |
| `GET /auth/oidc/callback` | Public | Complete OIDC flow (normal login or admin test) |
| `POST /logout` | Session | Logout (+ RP-initiated logout at Authentik) |
| `GET /` | User | Dashboard: getting-started guide, announcements, favourites, category overview, live widgets (§5.2) |
| `GET /c/{slug}` | User | Category page: sections with service cards, instructions and app links (§5.2) |
| `GET /c/other` | User | Automatic "Other" category (Authentik apps not placed anywhere) |
| `GET /search` | User | Search across the user's services |
| `POST /favourites/{service}` | User | Add or remove a favourite |
| `POST /guide/dismiss` | User | Dismiss the current getting-started guide |
| `GET /widgets/*` | User | htmx fragments for integration widgets (§5.3) |
| `GET /img/*` | User | Proxied and cached images from integrations |
| `GET /calendar` | User (only when configured) | Calendar: agenda and month views (§5.5) |
| `GET /calendar/events/{id}` | User (event must be visible to them) | Details of a Hearthport event (§5.5) |
| `GET /calendar/subscribe` | User (only when configured) | Feed keys, `webcal://` link, QR code and per-app instructions |
| `POST /calendar/keys` | User | Create a named feed key; the URL is shown once |
| `POST /calendar/keys/{id}/revoke` · `POST /calendar/keys/{id}/regenerate` | User (own keys) or admin | Revoke or replace a feed key |
| `POST /calendar/prefs` | User | Choose which sources and categories to include |
| `GET /cal/{key}.ics` | Public, authorised by the feed key | Per-user iCalendar feed (§5.5) |
| `GET /admin` | Admin | Status: OIDC state, override flag, Authentik reachability, version, calendar feed keys |
| `GET/POST /admin/branding` | Admin | Title, logo upload, Markdown login message, footer links, theme colour |
| `GET/POST /admin/auth` | Admin | OIDC + Authentik API config, Test & confirm |
| `GET/POST /admin/catalog` | Admin | Services, categories, sections, placements, unplaced apps, starter template, preview (§5.1) |
| `GET/POST /admin/dashboard` | Admin | Getting-started guide and announcements (§5.2) |
| `GET/POST /admin/calendar` | Admin | Hearthport events source on/off; create, edit, duplicate and delete events (§5.5) |
| `GET/POST /admin/integrations` | Admin | Integration settings, library and root-folder-to-category mapping, calendar events on/off, test connection (§5.3, §5.5) |
| `GET/POST /admin/account` | Local admin | Account page, including changing the local admin password |
| `GET/POST /admin/account/password` | Local admin (also allowed with a `password_change_required` session) | Change password; required after logging in with a generated password |
| `GET /healthz` / `GET /readyz` | Public | Liveness / readiness (DB reachable) |

The layout is described in §5.2. All pages are responsive, support light/dark mode, and work with the keyboard.

## 7. Data model

```sql
local_users   (id, username UNIQUE, password_hash, must_change BOOL,   -- true until a user sets the password
               password_changed_at, created_at, updated_at)
settings      (key PRIMARY KEY, value_json, updated_at)            -- branding, guide text + version, prefs, calendar.events_enabled
oidc_configs  (id, state CHECK(state IN ('draft','confirmed','superseded')),
               issuer_url, client_id, client_secret_enc, scopes, claim_map_json,
               admin_groups_json, ak_base_url, ak_token_enc, ak_app_slug,
               tested_at, tested_by, confirmed_at, confirmed_by, created_at)
sessions      (id PRIMARY KEY, user_kind, subject, data_enc, created_at, last_seen_at, expires_at)

-- Catalog (§5.1)
services      (id, source CHECK(source IN ('authentik','link')), ak_slug UNIQUE NULL,
               name, url, icon, icon_upload_id, description, instructions_md, new_tab BOOL,
               visibility CHECK(visibility IN ('all','groups')),  -- custom links only
               enabled BOOL, created_at, updated_at)
service_groups     (service_id REFERENCES services ON DELETE CASCADE, group_name,
                    PRIMARY KEY (service_id, group_name))
service_app_links  (id, service_id REFERENCES services ON DELETE CASCADE, platform, url, sort_order)
categories    (id, slug UNIQUE, name, icon, intro_md, sort_order)
sections      (id, category_id REFERENCES categories ON DELETE CASCADE, title,
               kind CHECK(kind IN ('request','consume','other')), sort_order)
placements    (section_id REFERENCES sections ON DELETE CASCADE,
               service_id REFERENCES services ON DELETE CASCADE, note_md, sort_order,
               PRIMARY KEY (section_id, service_id))

-- Integrations (§5.3)
integrations  (id, service_id UNIQUE REFERENCES services ON DELETE CASCADE, type, base_url,
               api_key_enc, config_json, enabled BOOL, updated_at)
integration_mappings (id, integration_id REFERENCES integrations ON DELETE CASCADE,
               remote_library_id, category_id REFERENCES categories ON DELETE CASCADE,   -- Plex section, Sonarr/Radarr root folder or tag
               visibility CHECK(visibility IN ('all','groups')), groups_json)

-- Calendar (§5.5); calendar on/off and event types live in integrations.config_json
calendar_feed_keys (id, sub REFERENCES users ON DELETE CASCADE, name, key_hash UNIQUE,
               created_at, last_used_at, revoked_at)
calendar_prefs     (sub PRIMARY KEY REFERENCES users ON DELETE CASCADE, sources_json, categories_json)
calendar_events    (id, title, body_md, location, url, starts_at, ends_at, all_day BOOL, tz,
               rrule, exceptions_json,                              -- cancelled or moved occurrences
               category_id REFERENCES categories ON DELETE SET NULL,
               visibility CHECK(visibility IN ('all','groups')), groups_json,
               sequence, created_by, created_at, updated_at)

-- Users and dashboard (§5.2)
users         (sub PRIMARY KEY, username, email, last_login_at,   -- OIDC users, no credentials
               ak_pk, groups_json, groups_updated_at)              -- kept for calendar feeds (§5.5)
user_prefs    (sub PRIMARY KEY REFERENCES users, guide_dismissed_version)
favourites    (sub REFERENCES users ON DELETE CASCADE, service_id REFERENCES services ON DELETE CASCADE,
               sort_order, PRIMARY KEY (sub, service_id))
announcements (id, body_md, starts_at, ends_at, groups_json, created_by, created_at)
audit_log     (id, at, actor, action, detail_json)                  -- logins, config changes
uploads       (id, kind, content_type, bytes BLOB/BYTEA, sha256, created_at)   -- logo, service icons
meta          (key PRIMARY KEY, value)                              -- schema info, key check value
```

Column types differ slightly between the two databases (for example `JSONB`/`TIMESTAMPTZ`/`BYTEA` on PostgreSQL, `TEXT`/`BLOB` on SQLite). Each database has its own migration files; the tables and meaning are the same.

Uploaded files (logo, service icons) are stored in the database rather than on disk. With PostgreSQL, the container then needs no persistent volume, as long as the secret key is provided (§7.1).

"OIDC confirmed" means: a row exists with `state='confirmed'`.

### 7.1 Database choice: SQLite (default) or external PostgreSQL

| | SQLite (default) | PostgreSQL (optional) |
|---|---|---|
| Enabled by | Nothing; used when `HEARTHPORT_DATABASE_URL` is unset | `HEARTHPORT_DATABASE_URL=postgres://…` (or `HEARTHPORT_DATABASE_URL_FILE`) |
| Where data lives | `/data/hearthport.db` on the volume | The external server; `/data` only needed if the secret key is auto-generated there |
| Supported versions | Bundled | PostgreSQL 14 or newer |
| Backups | Copy the volume (or `hearthport backup`, which uses SQLite's online backup) | The server's usual tools (`pg_dump`, snapshots) |

**Connecting**
- A standard connection URL, e.g. `postgres://hearthport:…@db.example.com:5432/hearthport?sslmode=verify-full`. `sslmode`, `sslrootcert` and a `search_path` (to use a schema other than `public`) are set in the URL. `HEARTHPORT_CA_FILE` is also trusted for the database's TLS certificate.
- Use `HEARTHPORT_DATABASE_URL_FILE` with a Docker secret to keep the password out of the environment. The password is always redacted in logs and on the admin status page.
- Hearthport needs its own database, or its own schema, and a user who owns it. It can share a PostgreSQL server with Authentik, but must not use Authentik's database.
- Pool settings: `HEARTHPORT_DB_MAX_CONNS` (default 10). Connections are checked on startup and by `/readyz`.

**Startup**
- If PostgreSQL isn't reachable yet (for example it's still starting in the same compose stack), Hearthport retries with backoff for up to `HEARTHPORT_DB_STARTUP_TIMEOUT` (default 60s), then exits with a clear error.
- Migrations and the bootstrap-admin step (§4.1) run inside a PostgreSQL advisory lock. If two containers start at once, only one migrates and generates the admin password.

**Secret key**
- Encrypted values in the database (OIDC client secret, Authentik token, sessions) can only be read with the same secret key. With PostgreSQL the database may outlive the container, so the key must be kept too: either set `HEARTHPORT_SECRET_KEY` / `_FILE`, or keep `/data` on a persistent volume.
- On first start Hearthport stores a small encrypted check value in `meta`. On each start it decrypts it. If that fails (wrong or lost key), Hearthport refuses to start and explains why, instead of silently failing to read the OIDC settings.

**Switching an existing install from SQLite to PostgreSQL**
- `hearthport migrate-db --to "$HEARTHPORT_DATABASE_URL"` copies every table from the current SQLite database into an empty PostgreSQL database, in one transaction, then checks row counts. Run it once with the container stopped, then set `HEARTHPORT_DATABASE_URL` and start as normal. Sessions are not copied, so users sign in again.
- The same secret key must be used afterwards, because encrypted values are copied as-is.

## 8. Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `HEARTHPORT_BASE_URL` | *(required for OIDC)* | Public URL, used to build the redirect URI and secure cookies |
| `HEARTHPORT_LISTEN_ADDR` | `:80` | Listen address |
| `HEARTHPORT_DATA_DIR` | `/data` | SQLite database and auto-generated secret key |
| `HEARTHPORT_DATABASE_URL` / `_FILE` | — (use SQLite) | PostgreSQL connection URL. When set, PostgreSQL is used instead of SQLite (§7.1) |
| `HEARTHPORT_DB_MAX_CONNS` | `10` | PostgreSQL connection pool size |
| `HEARTHPORT_DB_STARTUP_TIMEOUT` | `60s` | How long to wait for PostgreSQL at startup |
| `HEARTHPORT_ENABLE_LOCAL_LOGIN` | `false` | Break-glass: allow local login after OIDC is confirmed |
| `HEARTHPORT_RESET_ADMIN_PASSWORD` | `false` | Put the admin password back into the regenerate-on-every-boot state (§4.1) |
| `HEARTHPORT_SECRET_KEY` / `_FILE` | auto-generated to `/data/secret.key` | Key for at-rest encryption and cookie signing. Recommended with PostgreSQL (§7.1) |
| `HEARTHPORT_TRUSTED_PROXIES` | — | CIDRs whose `X-Forwarded-*` headers are trusted |
| `HEARTHPORT_SESSION_TTL` | `12h` | Absolute session lifetime |
| `HEARTHPORT_SESSION_IDLE` | `2h` | Sign out after this long without a request (capped at the TTL) |
| `HEARTHPORT_APP_CACHE_TTL` | `60s` | Per-user app list cache |
| `HEARTHPORT_STATUS_INTERVAL` | `60s` | How often service status checks run (§5.3) |
| `HEARTHPORT_INTEGRATION_TIMEOUT` | `5s` | Timeout for each integration API call |
| `HEARTHPORT_SEERR_TIMEOUT` | `60s` | Timeout for Seerr request lists, which can be slow (§5.3) |
| `HEARTHPORT_INTEGRATION_CACHE_TTL` | `5m` | Cache lifetime for integration lists (recently added, requests) |
| `HEARTHPORT_CALENDAR_CACHE_TTL` | `15m` | Cache lifetime for calendar events from plugins (§5.5) |
| `HEARTHPORT_CALENDAR_FEED_MAX_IDLE` | `90d` | Calendar feed keys stop working after this long without a portal sign-in |
| `HEARTHPORT_LOG_LEVEL` / `_FORMAT` | `info` / `text` | Logging (`json` available) |
| `HEARTHPORT_CA_FILE` | — | Extra CA bundle for privately signed Authentik or PostgreSQL certificates |

Environment variables control deployment and the break-glass behaviour.
Everything about OIDC and branding lives in the web UI, as required.

## 9. Security checklist
- CSRF tokens on every state-changing form (double-submit or synchronizer token); `SameSite=Lax` cookies.
- Security headers: CSP (no inline scripts), `X-Frame-Options: DENY`, `Referrer-Policy`, HSTS when `BASE_URL` is https.
- Session ID is rotated on login and privilege change. Logout invalidates the session on the server.
- Rate limiting and audit logging for local login attempts. Password comparison uses constant time.
- Secrets are never logged. The client secret and API token are write-only in the UI (shown as "••• set").
- Outbound Authentik calls have timeouts, TLS verification is on (custom CA supported), and response sizes are capped.
- Open-redirect protection: post-login `return_to` must be a relative path.
- Uploaded logos and icons are type-checked, size-capped, and re-served with a fixed content type.
- All admin-written Markdown (login message, guide, announcements, category intros, service instructions, notes, calendar event descriptions) is rendered and then sanitised with `bluemonday`. Only `http(s)` links are allowed.
- Integrations:
  - API keys are encrypted at rest, write-only in the UI, and never sent to the browser or logged.
  - Outbound calls are limited to admin-configured hosts, with timeouts, size limits and no cross-host redirects.
  - The image proxy only fetches from configured integration hosts.
- Calendar feeds (§5.5):
  - Feed keys are random, stored only as SHA-256 hashes, shown once, revocable per device, and redacted from logs.
  - Every feed request re-checks the user's Hearthport access in Authentik, and applies the same per-user filtering as the portal. If that can't be done, the feed serves the last copy built for that key or fails.
  - Keys expire after a period without a sign-in, are rate limited, and are revoked when the user loses access.
- Per-user integration data is always fetched for the signed-in user's own matched account and cached per user, never shared between users.
- Container runs as a non-root user with a read-only root filesystem; only `/data` is writable.
- PostgreSQL: TLS recommended (`sslmode=verify-full`); the connection password is read from a file/secret where possible and never logged; Hearthport's database user needs rights only on its own database or schema.

## 10. Docker packaging

The [Dockerfile](../Dockerfile) is a multi-stage build: a static `CGO_ENABLED=0` binary (SQLite is the pure-Go `modernc.org/sqlite`) copied into `gcr.io/distroless/static-debian12:nonroot`. It runs as uid 65532, keeps state in `/data` (owned by that user, so a fresh named volume is writable), works with a read-only root filesystem, and has a `HEALTHCHECK` that runs `hearthport healthcheck`.

Ready-to-use compose files are in [deploy/](../deploy/): `docker-compose.yml` (SQLite) and `docker-compose.postgres.yml` (PostgreSQL with file-based secrets).

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR by a GitHub Actions workflow on tags.

## 11. Proposed repository layout

```
cmd/hearthport/           main.go (serve, reset-admin-password, healthcheck subcommands)
cmd/hearthport-probe/     read-only API checks against real servers (Phase 0)
internal/probe/           checks used by hearthport-probe, with unit tests
internal/config/          env parsing
internal/store/           Store interface + shared contract tests
internal/store/sqlite/    SQLite implementation, queries, migrations
internal/store/postgres/  PostgreSQL implementation, queries, migrations
internal/crypto/          key management, AES-GCM, argon2id
internal/auth/            local login, OIDC client, login-method policy, sessions, CSRF
internal/authentik/       API client, app discovery (service-account token), cache
internal/catalog/         services, categories, sections, placements, per-user view building, starter template
internal/dashboard/       guide, announcements, favourites
internal/integrations/    Integration interface, registry, cache, image proxy
  status/ seerr/ plex/      one package per integration type
  sonarr/ radarr/           calendar plugins (§5.5)
internal/calendar/        event model, per-user filtering, ICS writer, feed keys,
                          built-in Hearthport events source and recurrence expansion
internal/web/             router, handlers, middleware, templates/, static/
assets/                   brand artwork source (SVG + generated PNG/ICO); copied into
                          internal/web/static/brand/ at build time and embedded with go:embed
docs/                     PLAN.md, authentik-setup.md
deploy/                   docker-compose.yml examples
deploy/dev/               throwaway test stack (compose.spike.yml) and seed.py
Dockerfile, Makefile, .github/workflows/
```

## 12. Roadmap

**Phase 0: Spike (done, 2026-10-01; see [docs/spike/phase0.md](spike/phase0.md))**
- A throwaway stack (`deploy/dev/compose.spike.yml`) with Authentik 2026.8, Seerr 3.5, Jellyfin 12.1 and Plex 1.43, seeded by `deploy/dev/seed.py`.
- Confirmed: `for_user` app discovery and the minimum service-account permissions; Seerr per-user requests with `X-API-User`; Jellyfin per-user recently added; Plex sections and recently added.
- A read-only probe tool (`cmd/hearthport-probe`) for checking real servers.
- **Still to confirm on the real network** (blocked from the build sandbox):
  - ~~Email matching on the `seerrng` fork~~: confirmed. Still open: how long its request list takes, and title lookups (TMDB)
  - ~~Authentik `for_user` with the owner's real users~~: confirmed on the target server with the least-privilege role
  - ~~Plex per-user sharing~~: confirmed on the target server via plex.tv and Tautulli via plex.tv and Tautulli
  - Sonarr and Radarr calendar APIs (probe checks added for §5.5; the dev stack starts them with empty libraries)

**Phase 1: Skeleton & bootstrap (done, KaHooli/Hearthport#5)**
- Go module, config, structured logging, `/healthz` and `/readyz`.
- Store interface with SQLite and PostgreSQL implementations and migrations; startup retry, advisory lock and secret-key check (§7.1).
- Bootstrap admin: password regenerated and printed on every boot until changed, forced password change on first login, local login, sessions, CSRF, logout.
- Base layout/templates, login page with static branding.
- Dockerfile and compose files (SQLite and PostgreSQL); CI (lint with `golangci-lint`, `go test`, image build). Store tests run against SQLite and against PostgreSQL 14 (oldest supported) and 18 (the project owner's deployment) as service containers.

**Phase 2: Admin & OIDC (done, KaHooli/Hearthport#6 and KaHooli/Hearthport#7)** (in two PRs: 2a is the admin area, branding, manual setup with Test & confirm, OIDC sign-in with the §4.5 check, and RP logout; 2b is "Set up with Authentik", the blueprint and the CI Authentik test)
- Admin area; branding editor (title, logo, Markdown message sanitized with `bluemonday`).
- OIDC config draft/test/confirm lifecycle; encrypted secrets.
- Login-method policy + `HEARTHPORT_ENABLE_LOCAL_LOGIN` override; RP-initiated logout.
- "Set up with Authentik" (one-time token) and blueprint download (§4.2.1, §4.2.2), tested against the throwaway Authentik in CI.
- Admin role mapping from groups.

**Phase 3: App discovery, catalog & portal UI**, in three pull requests:
- **3a**:
  - Authentik API client (service-account token), pagination, per-user cache (`HEARTHPORT_APP_CACHE_TTL`), stale fallback.
  - Access check at login and on refresh (§4.5).
  - Icon proxy, so the CSP keeps `img-src 'self'`.
  - Catalog: services (Authentik and custom links), categories, sections, placements, "Other", starter template, `/admin/catalog` (§5.1).
- **3b**:
  - Portal layout with left category menu and mobile drawer.
  - Category pages with service cards, instructions and app links; Other; search; favourites (§5.2).
  - Catalog preview as a group.
- **3c**: Dashboard: getting-started guide, announcements, favourites, category overview cards, `/admin/dashboard` (§5.2).

**Phase 4: Integrations**
- Integration framework: interface, admin settings with test connection, encrypted keys, cache, htmx widgets, image proxy (§5.3).
- Status checks for all services.
- Seerr "Your requests", and Plex "Recently added" with library-to-category mapping and per-user library access (plex.tv or Tautulli, with group visibility as the fallback).
- Calendar (§5.5):
  - core: event model, per-user filtering, page, "Upcoming" widget, user choices
  - built-in Hearthport events source with repeats, group targeting and `/admin/calendar`
  - per-user iCalendar feeds with feed keys
  - Sonarr and Radarr plugins with root-folder and tag mapping
  - feeds tested in iOS/macOS Calendar, Google Calendar, Outlook and Thunderbird

**Phase 5: Hardening & release**
- Security headers, rate limiting, audit log view, reset-password CLI, `backup` (SQLite) and `migrate-db` (SQLite → PostgreSQL) CLIs.
- Tests:
  - unit tests (login-method policy, claim mapping, crypto, catalog visibility rules)
  - integration tests with a mock OIDC provider and mock Seerr and Plex servers
  - an end-to-end test (Playwright) against a real Authentik container in CI
- `docs/authentik-setup.md` (step-by-step provider, `ak_pk` scope mapping, service account with an API-intent token and the `hearthport-discovery` role), `docs/integrations.md`, multi-arch release to GHCR, v1.0.0.

**Later (v1.1+)**
- Progressive Web App: manifest, service worker, offline page, install prompt (§5.4). Later, optional push notifications.
- More integrations: Jellyfin, Audiobookshelf, Kavita, Komga, Tautulli.
- More calendar plugins: Lidarr, Readarr, and a generic ICS import.
- Back-channel logout, Prometheus `/metrics`, i18n.

## 13. Acceptance criteria (v1)
1. A fresh container prints admin credentials. Restarting before a password change prints a **new** password, and the old one no longer works.
2. Logging in with the generated password only gives access to the change-password page. After changing it, the admin can use the rest of the UI.
3. After a user has changed the password, restarts print no password, and the user-chosen password keeps working.
4. Before OIDC is confirmed, only local login is offered.
5. An admin can save OIDC settings, test them, and cannot confirm unless the test user is in an admin group.
6. After confirmation, `/login` shows only the Authentik button and `POST /auth/local` returns 404.
7. With `HEARTHPORT_ENABLE_LOCAL_LOGIN=true`, both options appear and local login works.
8. Two Authentik users with different group bindings each see only their permitted apps. Removing a binding in Authentik removes the tile within the cache TTL.
9. If Authentik is unreachable, the dashboard never shows apps the user wasn't previously permitted to see.
10. A user not bound to the Hearthport application in Authentik can't sign in. If their binding is removed, their session ends within the cache TTL.
11. A custom-link service set to "all" is shown to every signed-in user. One limited to a group is shown only to members of that group. A `javascript:` URL is rejected.
12. After login the user lands on the dashboard. The left menu lists only categories that contain at least one service the user can access, and collapses into a drawer on a phone-sized screen.
13. A service placed in two categories (e.g. Plex in TV and Movies) appears in both. A Books category with Request, Read eBooks and Listen sections shows all three, in order, each with its services, instructions and app links.
14. An Authentik app the user can access that isn't placed anywhere appears under "Other". "Other" is hidden when empty.
15. The getting-started guide stays dismissed after the user dismisses it, and reappears when the admin publishes a new version. Announcements appear and expire on their dates and respect group targeting. Favourites persist across sessions.
16. The Seerr widget shows only the signed-in user's own requests. A Plex library not shared with a user (according to plex.tv or Tautulli, or the group fallback) isn't shown to them.
17. No integration API key or token appears in any HTML, JavaScript, network response to the browser or log line.
18. When a service is down, its status dot turns red and its widgets show "unavailable", and the dashboard and category pages still load promptly.
19. With `HEARTHPORT_DATABASE_URL` unset, Hearthport uses SQLite. With it set, Hearthport uses PostgreSQL, and every other criterion passes on both.
20. With PostgreSQL and no `/data` volume, Hearthport keeps its data across container recreation, as long as `HEARTHPORT_SECRET_KEY` is set. Starting with the wrong key fails with a clear error.
21. `hearthport migrate-db` moves an existing SQLite install to PostgreSQL with no loss of settings, catalog, favourites or the admin password.
22. With no calendar source switched on, there is no Calendar menu item or "Upcoming" widget, and `/calendar` and `/cal/*` return 404. After switching on Sonarr, the calendar appears for users who can access the Sonarr service, and only for them. Switching on only the built-in Hearthport events source also shows the calendar.
23. A user sees calendar events only for services, and mapped categories, that they can access. The feed for their key contains exactly the same events as their calendar page.
24. A feed key subscribed in iOS Calendar, Google Calendar and Thunderbird shows the events, and updates them without duplicates. A revoked or regenerated key returns 404.
25. When a user's access to Hearthport is removed in Authentik, their feed returns 404 within the cache TTL, and their keys are revoked. Keys stop working after `HEARTHPORT_CALENDAR_FEED_MAX_IDLE` without a sign-in.
26. No feed key or integration API key appears in any log line, and no feed contains a Sonarr or Radarr API key.
27. A weekly Hearthport event limited to one group:
    - appears only for that group's members, on the page and in their feeds
    - keeps its local time across a daylight-saving change
    - disappears from both when one occurrence is cancelled
    - shows its changes in subscribed calendar apps when edited, without duplicates

## 14. Decisions

| # | Question | Decision |
|---|---|---|
| 1 | Stack | Go + htmx (§2) |
| 2 | App discovery | Service-account token with `for_user` (§5) |
| 3 | Who can sign in | Any user Authentik permits to access the Hearthport application (§4.5) |
| 4 | Force bootstrap admin password change | Yes, on first login; password regenerated every boot until changed (§4.1) |
| 5 | Extra non-Authentik links | Yes, admin-managed custom links with optional group visibility (§5.1) |
| 6 | Database | SQLite by default; external PostgreSQL optional via `HEARTHPORT_DATABASE_URL` (§7.1). The project owner's own deployment uses PostgreSQL 18. |
| 7 | Portal structure | Dashboard home and a left category menu. Categories contain admin-defined sections (typed request / consume / other); a service can appear in many categories (§5.1, §5.2) |
| 8 | Apps not placed in a category | Shown under an automatic "Other" category (§5.1) |
| 9 | Dashboard content | Getting-started guide, announcements, favourites, category overview cards, live widgets (§5.2) |
| 10 | Live data | In v1: status checks, Seerr, Plex. Jellyfin, Audiobookshelf, Kavita, Komga and Tautulli later (§5.3) |
| 11 | Installable app | PWA in a later update (v1.1); v1 lays the groundwork (§5.4) |
| 12 | Jellyfin | Moved to later; the target server runs Plex. The Phase 0 findings are kept in §5.3 (2026-10-02) |
| 13 | Authentik setup | One-button setup with a one-time token, or a generated blueprint, following nextrmnl; manual setup stays available (§4.2.1–§4.2.3) |
| 14 | Calendar | Core feature, shown only once a source is switched on. Media sources are compiled-in plugins (Sonarr and Radarr in v1, Lidarr and Readarr later); admin-written events are a built-in source with repeats and group targeting. Feeds use per-user, per-device keys that are stored hashed, can be revoked, and expire when unused (§5.5) (2026-11-13) |

No open questions remain. Anything new that comes up in the Phase 0 spike will be added here.
