# Sync server

*From preview.19, experimental. The app syncs bookmarks, ten settings, shortcuts and, if you turn it on, the vault. Nobody
outside the project has reviewed it, and it was never tried between two real Macs. Keep a backup.*

The server keeps the encrypted data of your devices and passes it on. It cannot read it, reset a key or add a device. The
[sync design](sync-design.md) explains why, and the [protocol](sync-protocol.md#requests) has the requests.

## Run it

You need a computer that your devices reach, a domain that points to it, open ports 80 and 443, and Docker with Compose.

```sh
git clone https://github.com/stainless-browser/stainless.git
cd stainless/components/sync-server
echo "STAINLESS_SYNC_DOMAIN=sync.example.com" > .env
docker compose up -d --build
docker compose exec server stainless-sync-server invite
```

The last command prints an invitation. It works once, for 7 days, and lets one person store data here. Make one for each
person, not for each device.

[Caddy](https://caddyserver.com) gets the certificate and renews it. To check that it works, open
`https://sync.example.com/v1/health`: the page is empty and there is no error.

## Try it

`stainless-sync` is a device without a browser. It syncs short texts, and two folders are two devices. Use it only for test
data: the folder has the keys and texts unencrypted.

```sh
cargo install --locked --path components/sync-client
stainless-sync --device ~/sync-a create --server https://sync.example.com --invitation INVITATION
stainless-sync --device ~/sync-a add
```

The first command prints the recovery key, the last one a code. In another terminal, enter that code, and then agree in the
first one:

```sh
stainless-sync --device ~/sync-b join --server https://sync.example.com --name "Second device"
stainless-sync --device ~/sync-a send bookmarks "Hello"
stainless-sync --device ~/sync-b receive bookmarks
```

`devices`, `remove`, `recover` and `snapshot` try the rest, and `stainless-sync --help` lists everything. For a server whose certificate
this computer does not know, add `--certificate FILE.pem`. When you are done, delete the two folders and
run `cargo uninstall stainless-sync-client`.

Stainless built from the source can connect too: open `stainless://sync` and enter the address and an invitation. For
another device, choose **Add a device** there, and enter the code on `stainless://sync` of the other one. Bookmarks,
ten settings and keyboard shortcuts sync, and the vault if you turn that on on its page. With all devices lost, **Or
bring everything back** takes the recovery key. The command-line client can join too, but it sends texts that are not
bookmarks, so use a group of its own for it.

## Settings

Put them in `.env` and run `docker compose up -d` again.

| Setting | Default | Meaning |
| --- | --- | --- |
| `STAINLESS_SYNC_DOMAIN` | | The domain, without `https://` |
| `STAINLESS_SYNC_PORT` | 443 | The port for HTTPS. Then it is part of the address on the devices |
| `STAINLESS_SYNC_MAX_MEGABYTES` | 50 | Storage for each person |
| `STAINLESS_SYNC_MAX_DEVICES` | 20 | Devices for each person |
| `STAINLESS_SYNC_MAX_REQUESTS` | 600 | Requests in a minute for each person |
| `STAINLESS_SYNC_DASHBOARD_PASSWORD` | | At least 12 characters. Turns the [dashboard](#dashboard) on |
| `STAINLESS_SYNC_DASHBOARD_PORT` | 8481 | The port of the dashboard on this computer |

**Do not change the address later.** Devices sign it with each request, so they have to enter the new one.

## Dashboard

It shows the version, storage and limits, makes and revokes invitations, blocks devices and downloads a backup. It cannot
show what people sync, because the server cannot read it.

1. Put a password in `.env`, for example with
   `echo "STAINLESS_SYNC_DASHBOARD_PASSWORD=$(openssl rand -hex 16)" >> .env`, and run `docker compose up -d`.
2. Open `http://localhost:8481` on the server's computer. Any name goes with the password.

**From another computer,** go through SSH: `ssh -L 8481:localhost:8481 sync.example.com`, then open the same address. The
dashboard has no HTTPS, so do not open its port to a network.

**A blocked device** cannot sync until you allow it again. It keeps its data and its keys. If someone stole it, remove it in
Stainless on another device instead: only that keeps new data secret from it.

After 10 wrong passwords, nobody gets in until the minute is over.

## Update and back up

- **Update:** `git pull`, then `docker compose up -d --build`.
- **Back up:** use the dashboard, or the commands below. The server keeps running. A backup has only encrypted data, but
  also data that was deleted later. While it is made, it needs as much free space as the database.
- **Restore:** only if the server's data is lost. Devices remember what they saw and do not go back to an older state, so
  those that synced after the backup can stop syncing. Then turn sync off on all devices and make a new group. Put the file
  in the volume `stainless-sync_data` as `sync.db` while the server is stopped, without `sync.db-wal` and `sync.db-shm` of the old
  one.
- **Remove everything:** `docker compose down --volumes`. This deletes the data of all people on the server. What is on their
  devices stays.

```sh
docker compose exec server stainless-sync-server backup /data/backup.db
docker compose cp server:/data/backup.db .
```

The next backup needs another name, because it never replaces a file.

## PostgreSQL

The server keeps its data in one SQLite file, which is enough for many people. PostgreSQL is for those who run one anyway.
Decide before you start: nothing moves data from one to the other.

With Docker, a second file adds a PostgreSQL that only the server reaches:

```sh
echo "STAINLESS_SYNC_POSTGRES_PASSWORD=$(openssl rand -hex 16)" >> .env
echo "COMPOSE_FILE=compose.yaml:compose.postgres.yaml" >> .env
docker compose up -d --build
```

For your own PostgreSQL, set `STAINLESS_SYNC_DATABASE` to its address, such as
`postgres://user:password@host/name?sslmode=require`. Without `sslmode=require`, the connection is not encrypted if
PostgreSQL does not offer it. Its certificate must be one that the server's computer trusts. Give the server a database of
its own.

- **Back up** with `docker compose exec database pg_dump --username postgres postgres > backup.sql`. The dashboard and
  `backup` are for SQLite only.
- **One server** can use a database. A second one stops with an error.
- **Deleted data** stays in the files of PostgreSQL until it cleans up. SQLite overwrites it at once.

## Without Docker

The server is one program. It needs Rust and a C compiler to build:

```sh
cargo build --release --package stainless-sync-server
target/release/stainless-sync-server --database sync.db serve --url https://sync.example.com
```

It listens on `127.0.0.1:8480`. Put a reverse proxy with HTTPS in front of it that passes on paths and the
`Authorization` header unchanged, and allows requests of 40 MB that take a minute. With `STAINLESS_SYNC_DASHBOARD_PASSWORD`
in the environment, the dashboard is on `127.0.0.1:8481`. `stainless-sync-server serve --help` lists
the settings.
