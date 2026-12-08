# Phase 0 spike: findings

**Date:** 2026-10-01
**Goal:** before writing Hearthport, check the APIs it depends on behave the way [the plan](../PLAN.md) assumes.

## How it was tested

- **Throwaway stack** ([`deploy/dev/compose.spike.yml`](../../deploy/dev/compose.spike.yml)), matched to the versions running on the target server where possible:

  | Service | Version tested | Target server |
  |---|---|---|
  | Authentik | 2026.8.3 | 2026.8 |
  | Seerr | 3.5.0 (upstream) | `ghcr.io/kahooli/seerrng` (a Seerr fork) |
  | Jellyfin | 12.1.0 | not installed |
  | Plex Media Server | 1.43.4 (unclaimed) | `linuxserver/plex:latest` |
  | Tautulli | not run | `linuxserver/tautulli` |

- **Test data** comes from [`deploy/dev/seed.py`](../../deploy/dev/seed.py):
  - users alice, bob, carol and dave in different groups
  - apps bound to groups, plus one app with no bindings
  - a least-privilege service account
  - Jellyfin users with different library access
  - Seerr users with their own requests
- **Probe tool:** [`cmd/hearthport-probe`](../../cmd/hearthport-probe) is a read-only command (it only sends GET requests) that runs the same checks against any server. It has unit tests with fake servers in `internal/probe`.
- **Not testable from the build sandbox:** plex.tv, TMDB and `ghcr.io` downloads are blocked or refused there. Those parts are marked **to confirm** below, and the probe checks them on the real network ([Running the probe](#running-the-probe-against-your-servers)).

## Summary

| # | Question | Result |
|---|---|---|
| 1 | Can a non-superuser token list a given user's apps (`for_user`)? | **Yes**, with the `authentik_core.view_user_applications` permission. |
| 2 | Does `for_user` match what the user sees in Authentik? | **Yes.** Group bindings were respected for every test user. |
| 3 | Do apps with no bindings show to everyone? | **Yes.** Confirms the §4.5 risk; Hearthport should warn about them. |
| 4 | Can Hearthport check access to its own app with `check_access`? | **No, don't use it.** For a non-superuser token it silently checks the *token's* own account instead (here: "not allowed" for everyone). |
| 5 | Is paging the app list straightforward? | **No.** Authentik pages *before* filtering per user, so pages can be short or empty while more follow. |
| 6 | Can Seerr return only one user's requests? | **Yes**, and Seerr enforces it itself when called with `X-API-User`. |
| 7 | Can Hearthport users be matched to Seerr users by email? | **Yes, exact match only.** `?q=` is a substring search. Jellyfin-imported users have no real email. |
| 8 | Does Jellyfin "recently added" respect library access with one API key? | **Yes.** |
| 9 | Do Plex's library and recently-added APIs work as planned? | **Yes** on 1.43.4. Per-user sharing via plex.tv is **to confirm**. |

## Authentik (2026.8.3)

### Permissions for the service account
- **App listing:** `GET /api/v3/core/applications/?for_user=<pk>` needs **`authentik_core.view_user_applications`**. Without it the API answers `400 {"for_user":"User not found"}`, which looks like a bad user ID rather than a missing permission. Hearthport's setup check should explain this.
- **Looking up a user's pk by username** (`/core/users/?username=`) needs **`authentik_core.view_user`**. It isn't needed if the pk comes from a claim (see below).
- **Token type:** the token returned by *Create service account* is an app password and is **rejected by the API** ("Token invalid/expired"). An **API-intent token** must be created for the service account under *Directory → Tokens and App passwords*. The setup guide must say this.
- **Assigning the permissions:** create a role (e.g. `hearthport-discovery`) with these permissions and assign it to the service account. Roles can be assigned to a user directly in 2026.8.

### Behaviour
- **Results:** `for_user` results matched the group bindings exactly:

  | User | Groups | Apps returned |
  |---|---|---|
  | alice | media + books | 6 |
  | bob | media | 5 |
  | carol | none | only the unbound app |
  | dave | admins + media | the admin tool and the media apps |

- **Apps with no bindings are returned for every user.** This is the `core_default_app_access` system flag, on by default. Planned change: the admin status page warns about unbound apps when the token can read bindings (`authentik_policies.view_policybinding`, optional). The probe already does this.
- **Superusers:** the plain app list (no `for_user`) is filtered by the *caller's own* access, **even for a superuser**, unless `superuser_full_list=true` is passed.
- **`check_access` is unsafe for Hearthport:** `/core/applications/<slug>/check_access/?for_user=` only honours `for_user` when the token belongs to a **superuser**. Otherwise it evaluates the token's own user and returns `passing: false` without an error. Hearthport should check its own access by looking for its slug in the `for_user` list, as planned in §4.5.
- **Paging:** the list is **paged before it is filtered**. With `page_size=2`, carol's first page was empty while `next` was 2, and `count` is the total of *all* apps (7), not the user's. Hearthport must follow `next` until it is 0 and ignore `count`. Use `page_size=100` to keep the number of calls down.
- **New application fields** Hearthport should use:
  - `meta_hide`: the admin chose to hide the app from the user library; Hearthport should respect it.
  - `meta_icon_url` and `meta_icon_themed_urls`: ready-made icon URLs, including light and dark variants.
  - `launch_url`: already resolved, falls back to the provider's URL, and is empty when there isn't one.
- **Default `sub`:** the default `sub_mode` is `hashed_user_id`, which equals the user's `uid`. The users API can't be filtered by `uid`, so mapping `sub` to the user's pk needs either a username lookup (`view_user`) or **a custom scope mapping that adds the pk as a claim** (e.g. `return {"ak_pk": request.user.pk}`). The claim is simpler and needs fewer permissions; the setup guide will offer it, with username lookup as the fallback.
- **Docker note:** the test container had no IPv6, and Authentik's default `[::]` listeners crashed it on start. Setting `AUTHENTIK_LISTEN__HTTP/HTTPS/METRICS` to `0.0.0.0:…` fixed it. This doesn't affect Hearthport but is worth knowing for the compose examples.

## Seerr (3.5.0)

- **API key with `X-API-User`:** an API key plus `X-API-User: <seerr user id>` acts *as that user* (`middleware/auth.js`). For a normal user Seerr then:
  - returns only that user's requests from `GET /api/v1/request`, and
  - answers `403 "You do not have permission to view this user's requests."` when asked for someone else's with `requestedBy`.

  Hearthport should **always send `X-API-User`** as well as `requestedBy`, so Seerr enforces the scope even if Hearthport has a bug.
- **Request results are thin:** they carry only `media.tmdbId` and status. **Titles and posters need `/movie/{id}` or `/tv/{id}`**, which Seerr proxies to TMDB. Hearthport should cache these lookups (they rarely change) and show the request without a title if the lookup fails. These lookups couldn't run here because TMDB refused the sandbox; the probe checks them.
- **User search:** `GET /api/v1/user?q=` is a case-insensitive **substring** match over username, email, Plex username and Jellyfin username. Hearthport must keep only an **exact, case-insensitive email match**, and treat zero or several matches as "not linked".
- **Jellyfin-imported users:** they get their **username as their email** until they set one. Plex-imported users get their plex.tv email, which suits the target server (Plex). Planned change: add an optional username match as a fallback (already allowed by §5.3, "email or username").
- **To confirm:** the target server runs a fork (`seerrng`). The probe confirms the same endpoints and headers work there.

## Jellyfin (12.1.0)

- **Per-user results with one API key:** `GET /Items/Latest?userId=<id>` (and `/Users/<id>/Items/Latest`) returns only items from libraries that user can access. Alice (Movies only) got 2 items; Bob (Movies + TV) got 3.
- **User matching:** `GET /Users` with the API key lists users, for matching by username.
- **Not on the target server:** Jellyfin isn't installed there, so its integration is lower priority (see "Plan changes").

## Plex (1.43.4)

- **Confirmed on a local unclaimed server:**
  - `GET /identity` returns `machineIdentifier` and `version`.
  - `GET /library/sections` (JSON with `Accept: application/json`) returns sections with `key`, `title` and `type`.
  - `GET /library/sections/<key>/recentlyAdded?X-Plex-Container-Size=N` returns items with `title`, `type`, `thumb` and `addedAt`.
- **Per-user sharing (to confirm):** the plan assumed Plex can't say which libraries are shared with each user. Two sources should be able to:
  1. **plex.tv** `GET /api/servers/<machineIdentifier>/shared_servers` with the owner's token. It returns XML with one `SharedServer` per user and `Section shared="1"` entries. This was blocked from the sandbox; the probe checks it. The response also contains each user's access token, which Hearthport must never store or log.
  2. **Tautulli** `cmd=get_users` returns `shared_libraries` for each user. Tautulli runs on the target server; the probe checks it.

  If either works, Hearthport can show each user only the Plex libraries actually shared with them, instead of relying on the admin to set group visibility by hand (§5.3).

## Plan changes this leads to

Applied to [`docs/PLAN.md`](../PLAN.md) in the same change:

- **§5 Authentik:**
  - the exact permissions and token type
  - follow `next` across empty pages and ignore `count`
  - never use `check_access`
  - respect `meta_hide`; use `meta_icon_url`, `meta_icon_themed_urls` and `launch_url`
  - optional `ak_pk` claim to avoid needing `view_user`
- **§4.5:** warn admins about apps with no bindings.
- **§5.3 Seerr:**
  - always send `X-API-User`
  - exact email match, with username as a fallback
  - cache title and poster lookups
- **§5.3 Plex:** use per-user sharing from plex.tv, or Tautulli, when available; fall back to group visibility.
- **§12 Phase 0:** marked done, with the remaining real-network checks listed.

**Decided by the project owner (2026-10-02):**
- **Jellyfin moves to "later"**, because the target server runs Plex. Its design note stays in §5.3.
- **SQLite stays the default**, and PostgreSQL is used when `HEARTHPORT_DATABASE_URL` is set. The owner's deployment will use their existing PostgreSQL 18 server, so CI tests the store against PostgreSQL 14 and 18.

## Addendum (2026-10-02): automatic Authentik setup

Prompted by [nextrmnl](https://github.com/DerKezorm/nextrmnl)'s "authentik button": a one-time API token lets the app create its own OIDC provider and application, and a blueprint is offered as the no-token alternative. Both were prototyped for Hearthport against Authentik 2026.8.3; the design is in PLAN §4.2.1–§4.2.4.

- **`grant_types` is required on 2026.8.** A provider created through the API without it gets `grant_types: []`, and the authorize endpoint then redirects back with `error=invalid_request` for every sign-in. This was reproduced with the spike's own seed, which has now been fixed. Setting `["authorization_code"]` fixes it, and older Authentik versions ignore the field.
- **One-button setup works.** The prototype covered the signing key, the `ak_pk` scope mapping, the provider, the application (icon set by URL through `meta_icon`), the group bindings, and the service account with an API token and role. A second run left client ID, secret and token unchanged.
- **Real sign-in through the created provider.** It used the flow executor with the authorization-code flow and a token exchange, and the ID token contained:
  - `sub`: the user's UUID (`sub_mode: user_uuid`)
  - `ak_pk`: the user's pk (`5`), from the custom `hearthport` scope
  - `groups`: from Authentik's managed `profile` scope; no extra mapping is needed
  - `email_verified: false`: Authentik's managed email mapping since 2025.10. Hearthport doesn't rely on it.
- **Access control.** A user in none of the bound groups (carol) got Authentik's "Permission denied" page and was never redirected to Hearthport's callback.
- **Blueprint with preset secrets.** A blueprint can set a provider's `client_id` and `client_secret`, a token's `key`, a service-account user's `type` and `roles`, and a role's `permissions`. Importing it through `POST /api/v3/managed/blueprints/import/` succeeded. Signing in with the preset client secret then worked, and the preset token listed apps for a given user. So Hearthport can generate the secrets, write them into the blueprint and keep them, and nothing needs copying back after the import.
- **Minimum discovery permissions confirmed again.** With `ak_pk` in the ID token, the discovery account needs only `authentik_core.view_user_applications`, plus `authentik_policies.view_policybinding` for the unbound-apps warning. The probe now accepts `name=pk` test users to check exactly this setup.
- **Unbound-apps check without a superuser token.** A non-superuser token only lists apps its own account can open, but an app with no bindings is open to every account, so the check still finds all of them.

## Results from the target server (2026-11-25)

The project owner ran the probe on their Unraid server, as a throwaway `golang:1.24` container on the `internal` Docker network that Authentik, Seerr, Plex and Tautulli share. There were three runs, each after fixes to the setup; the third used the probe from PR #4.

| Area | Version | Result |
|---|---|---|
| Plex server | 1.43.6 | **Confirmed.** 5 sections (Movies, Anime, Documentaries, Reality, TV Shows); recently added with artwork for each |
| Plex per-user sharing (plex.tv) | — | **Confirmed.** `shared_servers` lists all 15 shared users with their sections (all have all 5 libraries today). **4 entries have neither username nor email**, so matching falls back to the Plex user ID (PLAN §5.3) |
| Tautulli | 2.19.1 | **Confirmed** as the fallback. 22 users: 21 with `shared_libraries`, 16 with an email |
| Authentik | 2026.8.6 | **Confirmed.** The least-privilege `hearthport-discovery` service account found the owner by email (their username differs from their login email), then listed their 45 applications with `for_user` in one page. Run 1 got 403 because the role wasn't assigned yet. In Authentik's UI, `view_user_applications` is labelled "View applications the user has access to". A second test user wasn't found by username or email; that's down to the test value, not the API |
| Authentik unbound apps | 2026.8.6 | **Confirmed working.** With `view_policybinding` granted, the check found one real application with no bindings (open to every Authentik user), which is exactly the case §4.5 warns about. The owner then bound a group to it, and the next run found none |
| Seerr (`seerrng`) | 3.72.40 | **Matching confirmed.** The API key works (15 users), and both test emails matched exactly one Seerr user, both Plex users. **The request list didn't answer within the probe's 15-second limit** for either user, so per-user scoping and title lookups couldn't be checked. Seerr checks Radarr and Sonarr while building that list, which can stall it. The probe now times it with a 90-second limit |

**Probe changes after these runs:**
- **Authentik user lookup:** an email-looking value is now also looked up by email, and a value with no single match suggests `name=pk`.
- **Token permissions:** when the token can read neither users nor bindings, the probe now points at the role assignment.
- **Plex sharing:** an entry with no username or email now shows as `Plex user #<id>`, with a count of how many there are.
- **Seerr test emails:** `example.com`, `example.org` and `example.net` addresses are flagged as placeholders instead of being searched.

**Still to re-run:** Seerr only, with the updated probe. It times the request list (1 request, then 20) with a 90-second limit, to find out whether the list is slow or hangs. The plan already treats it as slow (PLAN §5.3).

**Further probe changes after the later runs:**
- **Seerr request lists:** timed, with a separate 90-second limit (`request list speed` check).
- **Authentik unbound apps:** reports PASS when the token sees no apps, because an app open to everyone would always be visible.
- **Overall time limit:** the probe's default is now 10 minutes.

## Running the probe against your servers

The probe only reads (HTTP GET), masks email addresses in its report, and never prints tokens. Run it on a machine that can reach your servers; it needs Go 1.24 or newer.

```sh
git clone https://github.com/KaHooli/Hearthport && cd Hearthport
export HP_AUTHENTIK_URL=https://auth.example.com
export HP_AUTHENTIK_TOKEN=…            # API-intent token of the Hearthport service account
export HP_AUTHENTIK_APP_SLUG=hearthport  # if you've created the app already
export HP_AUTHENTIK_TEST_USERS=you,a-family-member   # or name=pk to skip the lookup
export HP_SEERR_URL=https://seerr.example.com HP_SEERR_API_KEY=… HP_SEERR_TEST_EMAILS=you@example.com
export HP_PLEX_URL=http://plex.lan:32400 HP_PLEX_TOKEN=…   # owner's X-Plex-Token
export HP_TAUTULLI_URL=http://tautulli.lan:8181 HP_TAUTULLI_API_KEY=…
export HP_SONARR_URL=http://sonarr.lan:8989 HP_SONARR_API_KEY=…   # calendar plugins (PLAN.md §5.5)
export HP_RADARR_URL=http://radarr.lan:7878 HP_RADARR_API_KEY=…
go run ./cmd/hearthport-probe > probe-report.md
```

Leave any service's URL unset to skip it. Check the report before sharing it. Titles in "recently added" and in the Sonarr and Radarr example events are shown as-is, root folder paths and tag names are listed, and usernames appear in the Plex sharing line.

The Sonarr and Radarr checks read each calendar from 7 days ago to `HP_CALENDAR_DAYS` ahead (default 30), monitored items only. They confirm the fields the calendar plugins need (Sonarr: `airDateUtc` and the series with its runtime; Radarr: the cinema, digital and physical release dates), and that each item falls under a root folder so it can be mapped to a category.

## Reproducing the throwaway stack

```sh
docker compose -f deploy/dev/compose.spike.yml up -d
python3 deploy/dev/seed.py > /tmp/hp-env.sh && . /tmp/hp-env.sh
go run ./cmd/hearthport-probe
docker compose -f deploy/dev/compose.spike.yml down -v   # when finished
```

The stack uses fixed development passwords and must not be exposed to a network. It keeps a Jellyfin container even though Jellyfin integration is postponed, because the test Seerr needs a media server to sign its users in.
