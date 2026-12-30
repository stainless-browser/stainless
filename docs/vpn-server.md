# Your own VPN server

A WireGuard server for your own devices, to use with [the VPN of a profile](vpn.md). Stainless runs no VPN servers: this one
is yours to pay for, update and keep secure.

What it is good for depends on where it runs:

| Where | Sites see | Good for |
| --- | --- | --- |
| At home | Your home address | Other networks, such as public Wi-Fi |
| On a rented server | The server's address, which only you use | Hiding your home address. The hosting company can see the server's traffic |

## Run it

You need a Linux computer or server with Docker and Compose, and a public address. At home, forward UDP port 51820 in your
router to that computer.

```sh
git clone https://github.com/stainless-browser/stainless.git
cd stainless/components/vpn/server
echo "VPN_ADDRESS=vpn.example.com" > .env
docker compose up -d
```

Get the file for your Mac:

```sh
docker compose cp server:/config/peer_mac/peer_mac.conf .
```

Bring it to the Mac, for example with `scp`, add it on `stainless://vpn`, and then delete both copies. **Whoever has the
file can use your server,** and may reach other devices in the server's network from there.

The image is [LinuxServer.io's](https://docs.linuxserver.io/images/docker-wireguard/). The keys stay in the volume
`config`.

## Settings

Put them in `.env`, then run `docker compose down` and `docker compose up -d`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `VPN_ADDRESS` | | The public address or name of the server |
| `VPN_PORT` | 51820 | The UDP port |
| `VPN_DEVICES` | `mac` | Names of letters and digits, such as `mac,laptop`. Each device gets its own file, `peer_NAME/peer_NAME.conf` |

**To remove a device,** take its name out of `VPN_DEVICES`. The others keep their files. The same name later brings the old
key back, so give a new name after you lost a device.

## Everyday tasks

| Task | How |
| --- | --- |
| Update | `docker compose pull`, then `docker compose up -d` |
| See who is connected | `docker compose exec server wg show` |
| Remove everything, with the keys | `docker compose down -v` |

## If it does not work

- **The page says that the server does not answer:** nothing arrives. Check the router, the server's firewall and
  `VPN_ADDRESS`. Once a device came through, `docker compose exec server wg show` has a *latest handshake*.
- **At home, from inside the same network,** many routers do not let you reach your own public address. Try from another one.
- **It is connected, but no page loads:** `docker compose exec server sysctl net.ipv4.ip_forward` has to be 1.
- **Sites load only over IPv4.** The server has no IPv6 for its devices.
