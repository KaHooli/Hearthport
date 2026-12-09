# Running Hearthport on Unraid

There are two ways to store Hearthport's data:

- **SQLite**: the simplest option. Hearthport keeps everything in one folder under `appdata`.
- **PostgreSQL 18 or newer**: use this if you already run PostgreSQL or want the database separate from the app.

Both use Unraid's own Docker page (**Docker → Add Container**). Switch the form to **Advanced View** (top right) so the *Extra Parameters* field shows.

> **Image:** the steps use `ghcr.io/kahooli/hearthport:latest`. Release images aren't published yet. Until they are, build the image yourself from this repository and use your own tag.

## Before you start

### Port 80 and Unraid's web UI

Hearthport listens on port 80 inside its container, but Unraid's own web UI already uses port 80 on the server. Pick one of these:

| Option | How | Then open |
|---|---|---|
| **Behind a reverse proxy** (recommended) | Put Hearthport on the same custom Docker network as your proxy (SWAG, Nginx Proxy Manager, Traefik, …) and point the proxy at `http://hearthport:80`. Don't add a host port. | `https://portal.example.com` |
| Another host port | Network type **Bridge**, port mapping host `8080` → container `80` | `http://SERVER-IP:8080` |
| Its own IP address | Network type **Custom: br0**, give it a free IP. No port mapping is needed. | `http://CONTAINER-IP` |

Users sign in through Authentik, so Hearthport should be served over HTTPS at a real hostname. Set that hostname as `HEARTHPORT_BASE_URL`.

### A Docker network for the containers

The proxy, Hearthport and PostgreSQL need to reach each other by container name. Do both steps once:

1. Go to **Settings → Docker**, enable **Advanced View**, and set **Preserve user defined networks** to *Yes*. You need to stop Docker to change it.
2. In the Unraid terminal (the `>_` icon), create the network:

   ```bash
   docker network create hearthport
   ```

   If your reverse proxy already has a network (e.g. `proxynet`), use that one instead, everywhere this guide says `hearthport`.

### The appdata folder

The container runs as Unraid's usual `nobody:users` (99:100). Create its folder with that owner:

```bash
mkdir -p /mnt/user/appdata/hearthport
```

```bash
chown 99:100 /mnt/user/appdata/hearthport
```

```bash
chmod 700 /mnt/user/appdata/hearthport
```

## Option A: SQLite

**Docker → Add Container**, then fill in:

| Field | Value |
|---|---|
| Name | `hearthport` |
| Repository | `ghcr.io/kahooli/hearthport:latest` |
| Network Type | `Custom: hearthport` (or Bridge / br0, see the port table above) |
| WebUI | `http://[IP]:[PORT:80]/` |
| Extra Parameters | `--user 99:100 --read-only --cap-drop ALL --security-opt no-new-privileges:true` |

Then use **Add another Path, Port, Variable…** to add:

| Type | Name | Container | Value |
|---|---|---|---|
| Path | Data | `/data` | `/mnt/user/appdata/hearthport` |
| Variable | Base URL | `HEARTHPORT_BASE_URL` | `https://portal.example.com` |
| Variable | Trusted proxies | `HEARTHPORT_TRUSTED_PROXIES` | the network's subnet, e.g. `172.18.0.0/16` (only behind a proxy; `docker network inspect hearthport` shows it) |
| Port | Web | `80` | `8080`. Add this only for the Bridge option. |

Click **Apply**. The database (`hearthport.db`) and the auto-generated secret key (`secret.key`) are created in `/mnt/user/appdata/hearthport`.

## Option B: PostgreSQL 18 or newer

### 1. The PostgreSQL container

Skip this step if you already run PostgreSQL 18 or newer. Check its version with:

```bash
docker exec postgres18 psql -U postgres -tAc 'show server_version'
```

Then jump to step 2.

Otherwise, **Docker → Add Container**:

| Field | Value |
|---|---|
| Name | `postgres18` |
| Repository | `postgres:18` |
| Network Type | `Custom: hearthport` |

Add these:

| Type | Container | Value |
|---|---|---|
| Path | `/var/lib/postgresql` | `/mnt/user/appdata/postgres18` |
| Variable | `POSTGRES_PASSWORD` | a long random password for the `postgres` superuser |

> **Map `/var/lib/postgresql`, not `/var/lib/postgresql/data`.** The official image changed this in version 18. Many older Unraid templates still use `/data`, and with 18 that path won't start or won't persist your data.

Don't publish port 5432 to the host. Hearthport reaches PostgreSQL over the Docker network.

### 2. A database and user for Hearthport

Run these in the Unraid terminal. Choose your own password and use it again in step 3.

```bash
docker exec -it postgres18 psql -U postgres -c "CREATE ROLE hearthport LOGIN PASSWORD 'CHANGE-ME'"
```

```bash
docker exec -it postgres18 psql -U postgres -c "CREATE DATABASE hearthport OWNER hearthport"
```

### 3. Hearthport's connection string

Keep the connection string in a file rather than a template variable. A variable would show up in Unraid's Docker page and in `docker inspect`.

```bash
printf 'postgres://hearthport:%s@postgres18:5432/hearthport?sslmode=disable' 'CHANGE-ME' > /mnt/user/appdata/hearthport/db_url
```

```bash
chown 99:100 /mnt/user/appdata/hearthport/db_url
```

```bash
chmod 600 /mnt/user/appdata/hearthport/db_url
```

`sslmode=disable` is fine here because the traffic stays on the server's private Docker network. For a PostgreSQL server on another machine, use `sslmode=verify-full`. If its certificate is from a private CA, also set `HEARTHPORT_CA_FILE`.

If the password contains `@`, `:`, `/`, `?` or `#`, percent-encode it, or pick a password made of letters and digits.

### 4. The Hearthport container

Set it up as in [Option A](#option-a-sqlite): same fields, same `/data` path. Then add one more variable:

| Type | Container | Value |
|---|---|---|
| Variable | `HEARTHPORT_DATABASE_URL_FILE` | `/data/db_url` |

Hearthport waits up to 60 seconds for PostgreSQL at start-up (`HEARTHPORT_DB_STARTUP_TIMEOUT`). Under **Docker**, unlock the container order and put `postgres18` above `hearthport` so it starts first.

The secret key is still generated in `/mnt/user/appdata/hearthport/secret.key`. It decrypts values stored in PostgreSQL, such as the OIDC client secret and sessions, so keep it with your database backups. To manage the key yourself instead:
1. Put the output of `openssl rand -base64 32` in a file readable by 99:100.
2. Point `HEARTHPORT_SECRET_KEY_FILE` at that file.

## First start

1. Open the container's log (click its icon, then **Logs**). Hearthport prints a temporary admin password. The password changes on every restart until you use it.
2. Sign in as `admin` and set your own password.
3. Open **Admin → Authentication** and use *Set up with Authentik* ([authentik-setup.md](authentik-setup.md)).
   - If Authentik runs on the same server, enter its address as Hearthport sees it, e.g. `http://authentik-server:9000` on the shared network, or its public `https://` URL.

Forgot the password? In the Unraid terminal, run:

```bash
docker exec hearthport /hearthport reset-admin-password
```

## Backups

- **SQLite:** back up `/mnt/user/appdata/hearthport`, e.g. with the *Appdata Backup* plugin, which stops the container first.
- **PostgreSQL:** back up the database, e.g. with this command:

  ```bash
  docker exec postgres18 pg_dump -U hearthport hearthport > hearthport.sql
  ```

  Also back up `/mnt/user/appdata/hearthport/secret.key`. A database restored without its key can't decrypt the stored secrets.

## Updating

Click **Check for Updates** on the Docker page, then **apply update**. Hearthport migrates the database on start.

For a new major PostgreSQL version, follow PostgreSQL's upgrade procedure (`pg_dump` and restore, or `pg_upgrade`). Changing the image tag alone isn't enough.
