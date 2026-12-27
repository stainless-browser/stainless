# Sync server

*The app does not sync yet. This is for trying the server.*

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

## Settings

Put them in `.env` and run `docker compose up -d` again.

| Setting | Default | Meaning |
| --- | --- | --- |
| `STAINLESS_SYNC_DOMAIN` | | The domain, without `https://` |
| `STAINLESS_SYNC_PORT` | 443 | The port for HTTPS. Then it is part of the address on the devices |
| `STAINLESS_SYNC_MAX_MEGABYTES` | 50 | Storage for each person |
| `STAINLESS_SYNC_MAX_DEVICES` | 20 | Devices for each person |
| `STAINLESS_SYNC_MAX_REQUESTS` | 600 | Requests in a minute for each person |

**Do not change the address later.** Devices sign it with each request, so they have to enter the new one.

## Update and back up

- **Update:** `git pull`, then `docker compose up -d --build`.
- **Back up:** `docker compose stop server`, copy the volume `stainless-sync_data`, then `docker compose start server`. A copy has
  only encrypted data, but also data that was deleted later.
- **Remove everything:** `docker compose down --volumes`. This deletes the data of all people on the server. What is on their
  devices stays.

## Without Docker

The server is one program. It needs Rust and a C compiler to build:

```sh
cargo build --release --package stainless-sync-server
target/release/stainless-sync-server --database sync.db serve --url https://sync.example.com
```

It listens on `127.0.0.1:8480`. Put a reverse proxy with HTTPS in front of it that passes on paths and the
`Authorization` header unchanged, and allows requests of 40 MB that take a minute. `stainless-sync-server serve --help` lists
the settings.
