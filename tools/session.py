#!/usr/bin/env python3
"""Direct handshake between the static unlock page and the waiting runner.

The runner exposes a small HTTPS handshake API through its Cloudflare tunnel.
The browser pins the ephemeral RSA public key from the session link, wraps the
vault key to that key, and receives the sealed command over the same direct
connection.  No third-party message relay or per-session topic is needed.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.parse
from contextlib import suppress
from pathlib import Path
from typing import Any

try:
    from . import vault
except ImportError:  # running as a plain script
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import vault  # type: ignore[no-redef]

MAX_ATTEMPTS = 50
MAX_REQUEST = 16_384
TOPIC_RE = re.compile(r"^[a-z0-9_-]{8,64}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
ENDPOINT_FORMAT = "secure-session-endpoint"
ENDPOINT_DOMAIN = b"secure-session-endpoint-v1\x00"

CORS_HEADERS = (
    "Access-Control-Allow-Origin: *\r\n"
    "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
    "Access-Control-Allow-Headers: Content-Type\r\n"
    "Cache-Control: no-store\r\n"
)


class SessionError(Exception):
    """Handshake or session failure."""


def write_text_atomic(path: Path, text: str, mode: int = 0o600) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        with suppress(OSError):
            temporary.unlink()
        raise


def topic_for(work_dir: Path) -> str:
    try:
        topic = (work_dir / "topic").read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SessionError("session is not initialized") from exc
    if not topic or not TOPIC_RE.fullmatch(topic):
        raise SessionError("invalid session topic")
    return topic


def normalize_public_url(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        raise SessionError("missing public URL")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise SessionError("invalid public URL")
    return f"https://{parsed.netloc}"


def rsa_generate(private_path: Path) -> tuple[str, str]:
    try:
        result = subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "RSA",
                "-pkeyopt", "rsa_keygen_bits:2048",
                "-out", str(private_path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
        )
        if result.returncode:
            raise SessionError("could not create the session key")
        os.chmod(private_path, 0o600)
        public = subprocess.run(
            ["openssl", "pkey", "-in", str(private_path), "-pubout", "-outform", "DER"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout
    except FileNotFoundError as exc:
        raise SessionError("OpenSSL is required") from exc
    except subprocess.CalledProcessError as exc:
        raise SessionError("could not create the session key") from exc
    return base64.b64encode(public).decode("ascii"), vault.b64u(public)


def rsa_decrypt(private_path: Path, ciphertext: bytes) -> bytes:
    try:
        result = subprocess.run(
            [
                "openssl", "pkeyutl", "-decrypt",
                "-inkey", str(private_path),
                "-pkeyopt", "rsa_padding_mode:oaep",
                "-pkeyopt", "rsa_oaep_md:sha256",
                "-pkeyopt", "rsa_mgf1_md:sha256",
            ],
            input=ciphertext,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except FileNotFoundError as exc:
        raise SessionError("OpenSSL is required") from exc
    if result.returncode or not result.stdout:
        raise SessionError("could not unwrap the session key")
    return result.stdout


def init_session(
    work_dir: Path,
    topic_override: str | None = None,
    nonce: str | None = None,
) -> str:
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(work_dir, 0o700)
    except OSError:
        pass
    topic = (topic_override or "").strip()
    if topic:
        if not TOPIC_RE.fullmatch(topic):
            raise SessionError("invalid session topic")
    else:
        topic = secrets.token_hex(16)
    nonce = (nonce or "").strip()
    if nonce and not NONCE_RE.fullmatch(nonce):
        raise SessionError("invalid handshake nonce")
    (work_dir / "topic").write_text(topic + "\n", encoding="utf-8")
    (work_dir / "started").write_text(str(int(time.time())) + "\n", encoding="utf-8")
    private_path = work_dir / "private.pem"
    public_b64, public_url = rsa_generate(private_path)
    (work_dir / "public.b64").write_text(public_b64 + "\n", encoding="utf-8")
    (work_dir / "public.url").write_text(public_url + "\n", encoding="utf-8")
    handshake = {
        "format": "secure-session-handshake",
        "version": 1,
        "topic": topic,
        "nonce": nonce,
        "public_key": public_url,
    }
    write_text_atomic(
        work_dir / "handshake.json",
        json.dumps(handshake, separators=(",", ":")) + "\n",
    )
    return topic


def seal_endpoint(key: bytes, url: str) -> dict[str, Any]:
    normalized = normalize_public_url(url)
    try:
        return vault.seal_bytes(
            key,
            normalized.encode("utf-8"),
            ENDPOINT_DOMAIN,
            fmt=ENDPOINT_FORMAT,
        )
    except vault.VaultError as exc:
        raise SessionError("could not seal the public endpoint") from exc


def endpoint_token(sealed: dict[str, Any]) -> str:
    encoded = json.dumps(sealed, separators=(",", ":")).encode("utf-8")
    return vault.b64u(encoded)


def set_handshake_url(work_dir: Path, url: str, key: bytes) -> dict[str, Any]:
    sealed = seal_endpoint(key, url)
    handshake_path = work_dir / "handshake.json"
    try:
        handshake = json.loads(handshake_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        handshake = {
            "format": "secure-session-handshake",
            "version": 1,
            "topic": topic_for(work_dir),
            "nonce": "",
            "public_key": (work_dir / "public.url").read_text(encoding="utf-8").strip(),
        }
    if not isinstance(handshake, dict):
        raise SessionError("invalid handshake file")
    handshake.pop("url", None)
    handshake["endpoint"] = sealed
    write_text_atomic(
        handshake_path,
        json.dumps(handshake, separators=(",", ":")) + "\n",
    )
    return sealed


def publish_command(work_dir: Path, command_file: Path) -> None:
    try:
        key = vault.b64ud((work_dir / "vault.key").read_text(encoding="ascii").strip())
    except OSError as exc:
        raise SessionError("session key is missing") from exc
    try:
        command = command_file.read_bytes()
    except OSError as exc:
        raise SessionError("could not read the command") from exc
    if not command or len(command) > 32_768:
        raise SessionError("invalid command")
    sealed = vault.seal_bytes(
        key, command, vault.COMMAND_DOMAIN, fmt=vault.COMMAND_FORMAT
    )
    write_text_atomic(
        work_dir / "command.json",
        json.dumps(sealed, separators=(",", ":")) + "\n",
    )


async def send_json(
    writer: asyncio.StreamWriter,
    status: int,
    payload: dict[str, Any] | None = None,
) -> None:
    reasons = {
        200: "OK",
        204: "No Content",
        400: "Bad Request",
        404: "Not Found",
        405: "Method Not Allowed",
        413: "Payload Too Large",
        503: "Service Unavailable",
    }
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = (
        f"HTTP/1.1 {status} {reasons.get(status, 'OK')}\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        + CORS_HEADERS
        + "\r\n"
    )
    writer.write(headers.encode("ascii") + body)
    await writer.drain()


async def proxy_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    raw_headers: bytes,
    tunnel_port: int,
) -> None:
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", tunnel_port), 8
        )
    except (OSError, asyncio.TimeoutError):
        await send_json(writer, 503, {"error": "tunnel is not ready"})
        return
    try:
        upstream_writer.write(raw_headers)
        await upstream_writer.drain()

        async def pipe(
            source: asyncio.StreamReader, destination: asyncio.StreamWriter
        ) -> None:
            try:
                while True:
                    chunk = await source.read(65_536)
                    if not chunk:
                        break
                    destination.write(chunk)
                    await destination.drain()
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass
            finally:
                with suppress(Exception):
                    if destination.can_write_eof():
                        destination.write_eof()

        tasks = [
            asyncio.create_task(pipe(reader, upstream_writer)),
            asyncio.create_task(pipe(upstream_reader, writer)),
        ]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        with suppress(Exception):
            upstream_writer.close()
            await upstream_writer.wait_closed()


class HandshakeServer:
    def __init__(
        self,
        work_dir: Path,
        vault_path: Path,
        tunnel_port: int,
        timeout: int,
    ) -> None:
        self.work_dir = work_dir
        self.vault_path = vault_path
        self.tunnel_port = tunnel_port
        self.timeout = timeout
        self.topic = topic_for(work_dir)
        self.private_path = work_dir / "private.pem"
        self.vault_key_path = work_dir / "vault.key"
        self.accepted_path = work_dir / "accepted"
        self.command_path = work_dir / "command.json"
        self.state = "waiting"
        self.accepted_id = ""
        self.rejected_id = ""
        self.attempts: set[str] = set()
        self.lock = asyncio.Lock()
        self.timeout_task: asyncio.Task[None] | None = None

    def current_state(self) -> str:
        if self.command_path.is_file():
            return "ready"
        if self.state == "waiting" and self.rejected_id:
            return "rejected"
        return self.state

    def status_payload(self) -> dict[str, Any]:
        state = self.current_state()
        payload: dict[str, Any] = {"t": "status", "v": 1, "state": state}
        if state in ("accepted", "ready") and self.accepted_id:
            payload["id"] = self.accepted_id
        elif state == "rejected" and self.rejected_id:
            payload["id"] = self.rejected_id
        return payload

    def command_payload(self) -> dict[str, Any]:
        try:
            sealed = json.loads(self.command_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            sealed = None
        if isinstance(sealed, dict):
            return {"t": "cmd", "v": 1, "cmd": sealed}
        return self.status_payload()

    async def expire(self) -> None:
        try:
            await asyncio.sleep(self.timeout)
        except asyncio.CancelledError:
            return
        async with self.lock:
            if self.state == "waiting":
                self.state = "timeout"
                write_text_atomic(self.work_dir / "timeout", "1\n")
                print("Timed out waiting for the passphrase.", flush=True)

    def verify_key(self, encoded: str) -> bytes:
        wrapped = vault.b64d(encoded, "session key")
        key = rsa_decrypt(self.private_path, wrapped)
        vault.open_vault(self.vault_path, key=key)
        return key

    def accept_key(self, key: bytes, attempt_id: str) -> None:
        write_text_atomic(self.vault_key_path, vault.b64u(key) + "\n")
        write_text_atomic(self.accepted_path, attempt_id + "\n")
        with suppress(OSError):
            self.private_path.unlink()
        self.state = "accepted"
        self.accepted_id = attempt_id
        self.rejected_id = ""
        if self.timeout_task is not None:
            self.timeout_task.cancel()
        print("Passphrase accepted.", flush=True)

    async def handle_key(self, payload: dict[str, Any]) -> dict[str, Any]:
        attempt_id = payload.get("id")
        encoded = payload.get("key")
        if not isinstance(attempt_id, str) or not NONCE_RE.fullmatch(attempt_id):
            raise SessionError("invalid attempt id")
        if not isinstance(encoded, str) or not encoded or len(encoded) > 4096:
            raise SessionError("invalid session key")
        async with self.lock:
            if self.state in ("locked", "timeout"):
                return {"accepted": False, "state": self.state}
            if self.state == "accepted":
                if attempt_id == self.accepted_id:
                    return {
                        "accepted": True,
                        "state": "accepted",
                        "id": self.accepted_id,
                    }
                return {
                    "accepted": False,
                    "state": "accepted",
                    "id": self.accepted_id,
                }
            if attempt_id in self.attempts:
                self.rejected_id = attempt_id
                return {"accepted": False, "state": "rejected", "id": attempt_id}
            if len(self.attempts) >= MAX_ATTEMPTS:
                self.state = "locked"
                write_text_atomic(self.work_dir / "locked", "1\n")
                return {"accepted": False, "state": "locked"}
            self.attempts.add(attempt_id)
            try:
                key = await asyncio.to_thread(self.verify_key, encoded)
            except Exception:
                self.rejected_id = attempt_id
                return {"accepted": False, "state": "rejected", "id": attempt_id}
            self.accept_key(key, attempt_id)
            return {"accepted": True, "state": "accepted", "id": attempt_id}

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_headers = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), 20
            )
            lines = raw_headers.decode("latin-1").split("\r\n")
            method, target, _version = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    name, value = line.split(":", 1)
                    headers[name.strip().lower()] = value.strip()
            parsed = urllib.parse.urlsplit(target)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path in (
                "/handshake/status",
                "/handshake/key",
                "/handshake/command",
            ):
                if method == "OPTIONS":
                    await send_json(writer, 204, None)
                    return
                if query.get("s", [""])[0] != self.topic:
                    await send_json(writer, 404, {"error": "not found"})
                    return
                if path == "/handshake/status" and method == "GET":
                    await send_json(writer, 200, self.status_payload())
                    return
                if path == "/handshake/command" and method == "GET":
                    await send_json(writer, 200, self.command_payload())
                    return
                if path == "/handshake/key" and method == "POST":
                    try:
                        length = int(headers.get("content-length", "0"))
                    except ValueError:
                        await send_json(writer, 400, {"error": "bad request"})
                        return
                    if length <= 0:
                        await send_json(writer, 400, {"error": "bad request"})
                        return
                    if length > MAX_REQUEST:
                        await send_json(writer, 413, {"error": "payload too large"})
                        return
                    try:
                        body = await asyncio.wait_for(reader.readexactly(length), 10)
                        payload = json.loads(body.decode("utf-8"))
                    except (asyncio.IncompleteReadError, asyncio.TimeoutError,
                            UnicodeDecodeError, json.JSONDecodeError):
                        await send_json(writer, 400, {"error": "bad request"})
                        return
                    if (
                        not isinstance(payload, dict)
                        or payload.get("t") != "key"
                        or payload.get("v") != 1
                    ):
                        await send_json(writer, 400, {"error": "bad request"})
                        return
                    try:
                        result = await self.handle_key(payload)
                    except SessionError as exc:
                        await send_json(writer, 400, {"error": str(exc)})
                        return
                    await send_json(writer, 200, result)
                    return
                await send_json(writer, 405, {"error": "method not allowed"})
                return

            if path == "/healthz" and method == "GET":
                await send_json(writer, 200, {"ok": True})
                return

            await proxy_connection(reader, writer, raw_headers, self.tunnel_port)
        except (
            asyncio.IncompleteReadError,
            asyncio.TimeoutError,
            ConnectionError,
            OSError,
            ValueError,
            UnicodeError,
        ):
            pass
        except Exception as exc:
            print(
                f"handshake server error: {type(exc).__name__}: {exc}",
                flush=True,
            )
        finally:
            with suppress(Exception):
                writer.close()
                await writer.wait_closed()


async def serve_handshake(
    work_dir: Path,
    vault_path: Path,
    port: int,
    tunnel_port: int,
    timeout: int,
) -> None:
    server_state = HandshakeServer(work_dir, vault_path, tunnel_port, timeout)
    server = await asyncio.start_server(
        server_state.handle_client, "127.0.0.1", port
    )
    print(
        f"handshake server listening on 127.0.0.1:{port}; "
        f"tunnel backend 127.0.0.1:{tunnel_port}",
        flush=True,
    )
    server_state.timeout_task = asyncio.create_task(server_state.expire())
    async with server:
        await server.serve_forever()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relay", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="action", required=True)

    init = sub.add_parser("init", help="create a session key pair")
    init.add_argument("--work-dir", required=True)
    init.add_argument("--topic", help="session id chosen by an automatic client")
    init.add_argument("--nonce", help="handshake nonce chosen by an automatic client")

    set_url = sub.add_parser("set-url", help="seal the public tunnel endpoint")
    set_url.add_argument("--work-dir", required=True)
    set_url.add_argument("--url", required=True)
    set_url.add_argument("--key-env", default="SESSION_VAULT_KEY")

    serve = sub.add_parser("serve", help="serve the direct handshake over the tunnel")
    serve.add_argument("--work-dir", required=True)
    serve.add_argument("--vault", required=True)
    serve.add_argument("--port", type=int, default=18081)
    serve.add_argument("--tunnel-port", type=int, default=18082)
    serve.add_argument("--timeout", type=int, default=1800)

    command = sub.add_parser("publish-command", help="encrypt and store the client command")
    command.add_argument("--work-dir", required=True)
    command.add_argument("--command-file", required=True)

    return parser


def main() -> int:
    args = build_parser().parse_args()
    work_dir = Path(getattr(args, "work_dir", "."))
    try:
        if args.action == "init":
            topic = init_session(work_dir, args.topic, args.nonce)
            print(f"Session initialized: {topic}")
        elif args.action == "set-url":
            key_text = os.environ.get(args.key_env, "").strip()
            if not key_text:
                raise SessionError("session key is not configured")
            key = vault.b64ud(key_text)
            sealed = set_handshake_url(work_dir, args.url, key)
            print(endpoint_token(sealed))
        elif args.action == "serve":
            asyncio.run(
                serve_handshake(
                    work_dir,
                    Path(args.vault),
                    args.port,
                    args.tunnel_port,
                    args.timeout,
                )
            )
        elif args.action == "publish-command":
            publish_command(work_dir, Path(args.command_file))
            print("Encrypted command stored.")
        return 0
    except KeyboardInterrupt:
        return 0
    except (SessionError, vault.VaultError) as exc:
        print(f"session error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
