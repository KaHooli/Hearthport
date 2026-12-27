# Hearthport

![Hearthport banner](assets/github-readme-banner.png)

A self-hosted, Docker-deployable application portal. Users sign in through
[Authentik](https://goauthentik.io/) (OIDC) and see only the applications
Authentik says they are allowed to access.

Once a source is configured, such as Sonarr, Radarr or events written by an admin,
Hearthport also shows a calendar of upcoming episodes, releases and events. Each user can subscribe to it from
their phone or computer through a private calendar feed
([design](docs/PLAN.md#55-calendar)).

> Status: Phase 2 (admin and OIDC) is done. Admins can set up sign-in with Authentik with one click (a one-time token), a blueprint, or by hand; test and confirm it; and edit the branding. Phase 3 is under way: Hearthport now finds each user's Authentik apps, signs people out when their access is removed, and admins can arrange apps into categories and sections at Admin → Catalog. The portal pages people use come next. Phase 0 (API spike) is in [docs/spike/phase0.md](docs/spike/phase0.md). The design and roadmap are in [docs/PLAN.md](docs/PLAN.md).

## Running it

```bash
docker compose -f deploy/docker-compose.yml up -d
```

On first start Hearthport prints a temporary admin password in its logs (`docker compose logs hearthport`). It changes on every restart until you sign in as `admin` and set your own. To use PostgreSQL instead of SQLite, see [deploy/docker-compose.postgres.yml](deploy/docker-compose.postgres.yml). On Unraid, follow [docs/unraid.md](docs/unraid.md) (SQLite or PostgreSQL 18+). The image `ghcr.io/kahooli/hearthport` is published (tags `latest`, `main`, `sha-<commit>`) after every update of `main` that passes CI. All settings are listed in [PLAN.md §8](docs/PLAN.md#8-configuration-environment-variables).

To sign users in with Authentik, set `HEARTHPORT_BASE_URL`, then open **Admin → Authentication** and use *Set up with Authentik* ([docs/authentik-setup.md](docs/authentik-setup.md) has all three options). Once you confirm it, the local admin form is off unless `HEARTHPORT_ENABLE_LOCAL_LOGIN=true` is set (the break-glass switch).

Forgot the password? Run `docker compose exec hearthport /hearthport reset-admin-password`; it prints a new temporary password. Or set `HEARTHPORT_RESET_ADMIN_PASSWORD=true` for one start.

## Development

Go 1.24. Hearthport listens on port 80 by default; when running the binary directly as a normal user, set `HEARTHPORT_LISTEN_ADDR=:8080`, because ports below 1024 need root. `make test` runs the tests (SQLite only); set `HEARTHPORT_TEST_POSTGRES_URLS` to a comma-separated list of PostgreSQL URLs to include the PostgreSQL store tests. The end-to-end test against a real Authentik runs with `-tags authentik_e2e` (see the top of `internal/web/authentik_e2e_test.go`). `make lint` needs [golangci-lint](https://golangci-lint.run/) v2, and `make generate` needs [sqlc](https://sqlc.dev/) 1.30 after editing `queries.sql`. `make brand` copies the artwork in `assets/` into the web UI.

## Brand assets

The editable artwork, favicon, PWA icons, Apple icons, and usage instructions are in [assets/](assets/README.md).
