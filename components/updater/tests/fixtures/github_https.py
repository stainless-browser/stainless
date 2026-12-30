"""Loopback-only HTTPS GitHub protocol fixture; never uses real credentials."""

import argparse
import hashlib
import json
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ROOT = "/repositories/1305167953/releases"
API = "https://api.github.com" + ROOT
# Listings name assets under the repository's current owner.
OWNER_ROOT = "/repos/stainless-browser/stainless/releases"
WEB_ROOT = "/stainless-browser/stainless/releases"
ATOM_ID = "tag:github.com,2008:Repository/{}/{}"
AUTHORIZATION = "Bearer synthetic-update-authorization"
MAX_METADATA_BYTES = 1024 * 1024
PAYLOAD = b"abc"
# Written by a test to add a signed feed to every source.
SIGNED = Path("signed.json")
# Other files that a test adds to the release on every source, such as patches.
FILES = Path("files")
# Update mirrors chosen by the user. The backup mirror is always healthy.
MIRROR = "mirror.example"
BACKUP = "backup.example"


def extra_files():
    return sorted(FILES.iterdir()) if FILES.is_dir() else []


def extra_urls(prefix):
    return {prefix + str(index + 10): path for index, path in enumerate(extra_files())}


def package_size():
    if not SIGNED.is_file():
        return len(PAYLOAD)
    statement = json.loads(json.loads(SIGNED.read_text())["signed"])
    return statement["feed"]["asset"]["size"]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def do_CONNECT(self):
        if self.path not in (
            "api.github.com:443",
            "github.com:443",
            "release-assets.githubusercontent.com:443",
            MIRROR + ":443",
            BACKUP + ":443",
        ):
            self.send_error(502, "Fixture refuses external destinations")
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        self.wfile.flush()
        self.connection = self.server.tls.wrap_socket(
            self.connection, server_side=True
        )
        self.rfile = self.connection.makefile("rb")
        self.wfile = self.connection.makefile("wb", buffering=0)
        self.close_connection = False

    def reply(self, body, status=200, declared_size=None, location=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header(
            "Content-Length", str(len(body) if declared_size is None else declared_size)
        )
        self.send_header("Connection", "close")
        if location is not None:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True

    def feed(self):
        scenario = self.server.scenario
        build = 10 if scenario == "skips_versions" else 2
        version = "0.1.0-preview.{}".format(build)
        return {
            "schema_version": 1,
            "product": "stainless",
            "release_tag": "stainless-preview-v" + version,
            "release": {
                "version": version,
                "build": 1 if scenario == "stale_build" else build,
                "channel": "preview",
                "profile_schema": 2 if scenario == "wrong_schema" else 1,
            },
            "os": "macos",
            "arch": "x86_64" if scenario == "wrong_target" else "arm64",
            "minimum_macos": "13.0",
            "chromium_revision": "a" * 40,
            "chromium_version": "156.0.8000.1",
            "asset": {
                "name": "Stainless-{}-macos-arm64.zip".format(version),
                "size": len(PAYLOAD),
                "sha256": (
                    "0" * 64
                    if scenario == "bad_hash"
                    else hashlib.sha256(PAYLOAD).hexdigest()
                ),
            },
        }

    def do_GET(self):
        scenario = self.server.scenario
        authorization = self.headers.get("Authorization")
        host = self.headers.get("Host")
        with open("requests.log", "a", encoding="ascii") as log:
            log.write(host + self.path + "\n")
        if host in (MIRROR, BACKUP):
            if authorization is not None:
                self.reply(b"Credential was sent to a mirror", 400)
            else:
                self.mirror("healthy" if host == BACKUP else self.server.mirror)
            return
        if host == "release-assets.githubusercontent.com":
            if authorization is not None:
                self.reply(b"Credential was forwarded to the CDN", 400)
            else:
                self.reply(PAYLOAD)
            return
        if authorization is not None and authorization != AUTHORIZATION:
            self.reply(b"Synthetic authorization rejected", 401)
            return
        if scenario == "public_only" and authorization is not None:
            self.reply(b"Public fixture received an unexpected credential", 400)
            return
        if scenario == "private_repo" and authorization is None:
            self.reply(b"Not Found", 404)
            return
        web = self.headers.get("Host") == "github.com"
        if web and authorization is not None:
            self.reply(b"Credential was sent to github.com", 400)
            return
        if scenario == "rate_limited" or (scenario == "api_rate_limited" and not web):
            self.send_response(429 if web else 403)
            self.send_header("Content-Length", "0")
            if not web:
                self.send_header("X-RateLimit-Remaining", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            return
        if scenario == "offline":
            self.connection.shutdown(socket.SHUT_RDWR)
            self.close_connection = True
            return
        if scenario in ("denied_401", "denied_403"):
            self.reply(
                b"Synthetic denial reflecting " + (authorization or "").encode(),
                int(scenario[-3:]),
            )
            return
        request = urlsplit(self.path)
        path = request.path
        if web:
            self.web(path)
            return
        if scenario == "foreign_repository_redirect" and path == ROOT:
            self.reply(
                b"", 301,
                location="https://api.github.com/repositories/1/releases?" + request.query,
            )
            return
        api = "https://api.github.com" + OWNER_ROOT
        if path.startswith(OWNER_ROOT + "/"):
            path = ROOT + path[len(OWNER_ROOT):]
        feed = self.feed()
        metadata = b"{" if scenario == "bad_feed" else json.dumps(feed).encode()
        if path == ROOT:
            release = {
                "tag_name": feed["release_tag"],
                "draft": False,
                "prerelease": True,
                "assets": [
                    {
                        "name": "stainless-preview.json",
                        "url": api + "/assets/1",
                        "size": len(metadata),
                    },
                    {
                        "name": feed["asset"]["name"],
                        "url": api + "/assets/2",
                        "size": package_size(),
                    },
                ],
            }
            if SIGNED.is_file():
                release["assets"].append(
                    {
                        "name": "stainless-preview.signed.json",
                        "url": api + "/assets/3",
                        "size": SIGNED.stat().st_size,
                    }
                )
            for url, path in extra_urls(api + "/assets/").items():
                release["assets"].append(
                    {"name": path.name, "url": url, "size": path.stat().st_size}
                )
            releases = [release]
            if scenario == "skips_versions":
                # An unusable release between the installed and the newest one, listed first.
                between = "stainless-preview-v0.1.0-preview.9"
                releases.insert(0, dict(release, tag_name=between, assets=[]))
            body = json.dumps(releases).encode()
            if scenario == "bad_json":
                body = b"{"
            elif scenario.startswith("metadata_"):
                limit = MAX_METADATA_BYTES + (scenario == "metadata_over_limit")
                body += b" " * (limit - len(body))
            self.reply(body)
        elif path == ROOT + "/assets/1":
            self.reply(metadata)
        elif path == ROOT + "/assets/3" and SIGNED.is_file():
            self.reply(SIGNED.read_bytes())
        elif path in extra_urls(ROOT + "/assets/"):
            self.reply(extra_urls(ROOT + "/assets/")[path].read_bytes())
        elif path == ROOT + "/assets/2":
            if scenario == "redirect":
                self.reply(
                    b"", 302,
                    location="https://release-assets.githubusercontent.com/fixture.zip",
                )
            elif scenario == "untrusted_redirect":
                self.reply(b"", 302, location="https://untrusted.invalid/fixture.zip")
            elif scenario == "downgrade_redirect":
                self.reply(
                    b"", 302,
                    location="http://release-assets.githubusercontent.com/fixture.zip",
                )
            elif scenario == "excessive_redirects":
                self.reply(b"", 302, location=API + "/assets/2")
            elif scenario == "truncated":
                self.reply(PAYLOAD[:-1], declared_size=len(PAYLOAD))
            elif scenario == "oversized":
                self.reply(PAYLOAD + b"x")
            else:
                self.reply(PAYLOAD)
        else:
            self.reply(b"Unknown synthetic endpoint", 404)

    def mirror(self, scenario):
        """Serves the documented mirror layout below /stainless/."""
        if self.server.mirror_root is not None:
            root = self.server.mirror_root.resolve()
            path = (root / self.path.removeprefix("/stainless/")).resolve()
            if path.is_relative_to(root) and path.is_file():
                self.reply(path.read_bytes())
            else:
                self.reply(b"Not in the mirror", 404)
            return
        feed = self.feed()
        payload = PAYLOAD
        if scenario in ("current", "stale"):
            build = 1 if scenario == "current" else 0
            version = "0.1.0-preview.{}".format(build)
            feed["release"].update(version=version, build=1)
            feed["release_tag"] = "stainless-preview-v" + version
            feed["asset"]["name"] = "Stainless-{}-macos-arm64.zip".format(version)
        elif scenario == "wrong_target":
            feed["arch"] = "x86_64"
        elif scenario in ("bad_payload", "replaced"):
            payload = b"abd"
            if scenario == "replaced":
                feed["asset"]["sha256"] = hashlib.sha256(payload).hexdigest()
        path = "/stainless/{}/{}".format(feed["release_tag"], feed["asset"]["name"])
        extra = FILES / self.path.removeprefix("/stainless/{}/".format(feed["release_tag"]))
        if scenario == "down":
            self.reply(b"Synthetic mirror outage", 503)
        elif extra in extra_files():
            self.reply(extra.read_bytes())
        elif self.path == "/stainless/stainless-preview.json":
            self.reply(json.dumps(feed).encode())
        elif self.path == "/stainless/stainless-preview.signed.json" and SIGNED.is_file():
            self.reply(SIGNED.read_bytes())
        elif self.path == path and scenario == "same_origin_redirect":
            self.reply(b"", 302, location="/stainless/moved.zip")
        elif self.path == path and scenario == "foreign_redirect":
            self.reply(b"", 302, location="https://" + BACKUP + self.path)
        elif self.path in (path, "/stainless/moved.zip"):
            self.reply(payload)
        else:
            self.reply(b"Unknown synthetic endpoint", 404)

    def web(self, path):
        """Serves github.com's public release feed and download redirects."""
        scenario = self.server.scenario
        feed = self.feed()
        tag = feed["release_tag"]
        if path == WEB_ROOT + ".atom":
            if scenario == "bad_atom":
                self.reply(b"<html>Synthetic captive portal</html>")
                return
            # The newest preview is listed after decoys: an older preview, a foreign
            # repository's newer tag and a non-preview tag.
            entries = [
                (1305167953, "stainless-preview-v0.1.0-preview.1"),
                (1, "stainless-preview-v9.0.0-preview.1"),
                (1305167953, "v9.0.0"),
                (1305167953, tag),
            ]
            if scenario == "skips_versions":
                entries.append((1305167953, "stainless-preview-v0.1.0-preview.9"))
            body = '<?xml version="1.0"?>\n<feed xmlns="http://www.w3.org/2005/Atom">\n'
            for repository, name in entries:
                body += "<entry><id>{}</id><title>Synthetic</title></entry>\n".format(
                    ATOM_ID.format(repository, name)
                )
            self.reply((body + "</feed>\n").encode())
        elif path == "{}/download/{}/stainless-preview.json".format(WEB_ROOT, tag):
            self.reply(json.dumps(feed).encode())
        elif (
            path == "{}/download/{}/stainless-preview.signed.json".format(WEB_ROOT, tag)
            and SIGNED.is_file()
        ):
            self.reply(SIGNED.read_bytes())
        elif (
            extra := FILES / path.removeprefix("{}/download/{}/".format(WEB_ROOT, tag))
        ) in extra_files():
            self.reply(extra.read_bytes())
        elif path == "{}/download/{}/{}".format(WEB_ROOT, tag, feed["asset"]["name"]):
            self.reply(
                b"", 302,
                location="https://release-assets.githubusercontent.com/fixture.zip",
            )
        else:
            self.reply(b"Unknown synthetic endpoint", 404)


parser = argparse.ArgumentParser()
parser.add_argument("--scenario", required=True)
parser.add_argument("--mirror", default="healthy")
parser.add_argument("--mirror-root", type=Path)
args = parser.parse_args()
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.daemon_threads = True
server.scenario = args.scenario
server.mirror = args.mirror
server.mirror_root = args.mirror_root
server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.tls.load_cert_chain("server.pem", "server-key.pem")
Path("port.tmp").write_text(str(server.server_port), encoding="ascii")
Path("port.tmp").replace("port")
server.serve_forever()
