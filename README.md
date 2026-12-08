# Hearthport

![Hearthport banner](assets/github-readme-banner.png)

A self-hosted, Docker-deployable application portal. Users sign in through
[Authentik](https://goauthentik.io/) (OIDC) and see only the applications
Authentik says they are allowed to access.

Once a source is configured, such as Sonarr, Radarr or events written by an admin,
Hearthport also shows a calendar of upcoming episodes, releases and events. Each user can subscribe to it from
their phone or computer through a private calendar feed
([design](docs/PLAN.md#55-calendar)).

> Status: Phase 1 (skeleton and bootstrap) in progress: the server runs, the local admin can sign in, and there's not much else yet. Phase 0 (API spike) is in [docs/spike/phase0.md](docs/spike/phase0.md). The design and roadmap are in [docs/PLAN.md](docs/PLAN.md).

## Running it

```bash
docker compose -f deploy/docker-compose.yml up -d
```

On first start Hearthport prints a temporary admin password in its logs (`docker compose logs hearthport`). It changes on every restart until you sign in as `admin` and set your own. To use PostgreSQL instead of SQLite, see [deploy/docker-compose.postgres.yml](deploy/docker-compose.postgres.yml). All settings are listed in [PLAN.md §8](docs/PLAN.md#8-configuration-environment-variables).

Forgot the password? Run `docker compose exec hearthport /hearthport reset-admin-password`; it prints a new temporary password. Or set `HEARTHPORT_RESET_ADMIN_PASSWORD=true` for one start.

## Development

Go 1.24. `make test` runs the tests (SQLite only); set `HEARTHPORT_TEST_POSTGRES_URLS` to a comma-separated list of PostgreSQL URLs to include the PostgreSQL store tests. `make lint` needs [golangci-lint](https://golangci-lint.run/) v2, and `make generate` needs [sqlc](https://sqlc.dev/) 1.30 after editing `queries.sql`. `make brand` copies the artwork in `assets/` into the web UI.

## Brand assets

The editable artwork, favicon, PWA icons, Apple icons, and usage instructions are in [assets/](assets/README.md).
