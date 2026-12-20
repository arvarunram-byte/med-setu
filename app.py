from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from pathlib import Path
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server

MAX_PDF_BYTES = 25 * 1024 * 1024
PASSWORD_ITERATIONS = 210_000
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/share.js": ("share.js", "text/javascript; charset=utf-8"),
}
CONTENT_SECURITY_POLICY = "default-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'"


def clean_filename(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(character for character in name if character >= " " and character != "\x7f")
    return name.strip()[:180] or "document.pdf"


def hash_password(password: str) -> tuple[str, str]:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return salt.hex(), digest.hex()


def verify_password(record: dict, password: str) -> bool:
    try:
        salt = bytes.fromhex(record["password_salt"])
        expected = bytes.fromhex(record["password_hash"])
        iterations = int(record["password_iterations"])
    except (KeyError, TypeError, ValueError):
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(candidate, expected)


def parse_byte_range(header: str | None, size: int) -> tuple[int, int] | None:
    if header is None:
        return None
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", header.strip())
    if match is None or size <= 0:
        raise ValueError("Invalid range")
    first, last = match.groups()
    if not first and not last:
        raise ValueError("Invalid range")
    if not first:
        length = int(last)
        if length <= 0:
            raise ValueError("Invalid range")
        start = max(size - length, 0)
        end = size - 1
    else:
        start = int(first)
        end = int(last) if last else size - 1
        if start >= size or end < start:
            raise ValueError("Invalid range")
        end = min(end, size - 1)
    return start, end


def content_disposition(filename: str) -> str:
    ascii_name = filename.encode("ascii", "ignore").decode("ascii")
    ascii_name = ascii_name.replace('"', "").replace("\\", "") or "document.pdf"
    return f"inline; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename)}"


def file_chunks(path: Path, start: int, length: int):
    with path.open("rb") as file:
        file.seek(start)
        remaining = length
        while remaining > 0:
            chunk = file.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk


class PdfStore:
    def __init__(self, data_dir: Path, token_ttl: float = 120):
        self.data_dir = data_dir
        self.pdf_dir = data_dir / "pdfs"
        self.index_path = data_dir / "index.json"
        self.token_ttl = token_ttl
        self.lock = threading.RLock()
        self.pdf_dir.mkdir(parents=True, exist_ok=True)
        self.records, self.shares = self._load_state()

    def _load_state(self) -> tuple[dict[str, dict], dict[str, dict]]:
        if not self.index_path.exists():
            return {}, {}
        with self.index_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
        if not isinstance(data, dict):
            raise ValueError("Invalid PDF index")
        if "pdfs" in data or "shares" in data:
            records = data.get("pdfs", {})
            shares = data.get("shares", {})
        else:
            records = data
            shares = {}
        if not isinstance(records, dict) or not isinstance(shares, dict):
            raise ValueError("Invalid PDF index")
        return records, shares

    def _save_state(self) -> None:
        temporary_path = self.index_path.with_name(self.index_path.name + ".tmp")
        with temporary_path.open("w", encoding="utf-8") as file:
            json.dump({"pdfs": self.records, "shares": self.shares}, file, indent=2)
        temporary_path.replace(self.index_path)

    @staticmethod
    def _public_record(record: dict) -> dict:
        return {
            "id": record["id"],
            "name": record["name"],
            "opened": record["opened"],
            "created_at": record["created_at"],
        }

    @staticmethod
    def _public_share(record: dict) -> dict:
        return {
            "id": record["id"],
            "pdf_id": record["pdf_id"],
            "opened": record["opened"],
            "created_at": record["created_at"],
        }

    def _get_record(self, pdf_id: str) -> dict:
        try:
            return self.records[pdf_id]
        except KeyError:
            raise KeyError(pdf_id) from None

    def _get_share(self, share_id: str) -> dict:
        try:
            return self.shares[share_id]
        except KeyError:
            raise KeyError(share_id) from None

    def _issue_token(self, record: dict) -> str:
        token = secrets.token_urlsafe(32)
        record["access_token_hash"] = hashlib.sha256(token.encode("utf-8")).hexdigest()
        record["access_token_expires"] = time.time() + self.token_ttl
        return token

    def _valid_token(self, record: dict, token: str) -> bool:
        expected_hash = record.get("access_token_hash")
        expires = float(record.get("access_token_expires", 0.0))
        if not expected_hash or not token or time.time() >= expires:
            return False
        actual_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return hmac.compare_digest(actual_hash, expected_hash)

    @staticmethod
    def _content_url(pdf_id: str, token: str) -> str:
        return f"/api/pdfs/{pdf_id}/content?{urlencode({'token': token})}"

    @staticmethod
    def _share_content_url(share_id: str, token: str) -> str:
        return f"/api/share/{share_id}/content?{urlencode({'token': token})}"

    def create_pdf(self, filename: str, password: str, content: bytes) -> dict:
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters")
        if len(content) > MAX_PDF_BYTES:
            raise ValueError("PDF exceeds the 25 MB limit")
        if not content.startswith(b"%PDF-"):
            raise ValueError("Uploaded file is not a PDF")
        with self.lock:
            pdf_id = secrets.token_hex(8)
            while pdf_id in self.records:
                pdf_id = secrets.token_hex(8)
            salt, password_hash = hash_password(password)
            record = {
                "id": pdf_id,
                "name": clean_filename(filename),
                "opened": False,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "password_salt": salt,
                "password_hash": password_hash,
                "password_iterations": PASSWORD_ITERATIONS,
                "access_token_hash": None,
                "access_token_expires": 0.0,
            }
            (self.pdf_dir / f"{pdf_id}.pdf").write_bytes(content)
            self.records[pdf_id] = record
            self._save_state()
            return self._public_record(record)

    def list_pdfs(self) -> list[dict]:
        with self.lock:
            records = sorted(
                self.records.values(), key=lambda record: record["created_at"], reverse=True
            )
            return [self._public_record(record) for record in records]

    def open_pdf(self, pdf_id: str) -> dict:
        with self.lock:
            record = self._get_record(pdf_id)
            if record["opened"]:
                record["access_token_hash"] = None
                record["access_token_expires"] = 0.0
                self._save_state()
                return {"requires_password": True}
            record["opened"] = True
            token = self._issue_token(record)
            self._save_state()
            return {
                "requires_password": False,
                "content_url": self._content_url(pdf_id, token),
            }

    def unlock_pdf(self, pdf_id: str, password: str) -> dict | None:
        with self.lock:
            record = self._get_record(pdf_id)
            if not verify_password(record, password):
                return None
            token = self._issue_token(record)
            self._save_state()
            return {"content_url": self._content_url(pdf_id, token)}

    def content_for_token(self, pdf_id: str, token: str) -> tuple[Path, str] | None:
        with self.lock:
            record = self._get_record(pdf_id)
            if not self._valid_token(record, token):
                return None
            path = self.pdf_dir / f"{pdf_id}.pdf"
            if not path.is_file():
                return None
            return path, record["name"]

    def create_share(self, pdf_id: str) -> dict:
        with self.lock:
            self._get_record(pdf_id)
            share_id = secrets.token_hex(8)
            while share_id in self.shares:
                share_id = secrets.token_hex(8)
            record = {
                "id": share_id,
                "pdf_id": pdf_id,
                "opened": False,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "access_token_hash": None,
                "access_token_expires": 0.0,
            }
            self.shares[share_id] = record
            self._save_state()
            return self._public_share(record)

    def share_exists(self, share_id: str) -> bool:
        with self.lock:
            return share_id in self.shares

    def open_share(self, share_id: str) -> dict:
        with self.lock:
            record = self._get_share(share_id)
            if record["opened"]:
                record["access_token_hash"] = None
                record["access_token_expires"] = 0.0
                self._save_state()
                return {"requires_password": True}
            record["opened"] = True
            token = self._issue_token(record)
            self._save_state()
            return {
                "requires_password": False,
                "content_url": self._share_content_url(share_id, token),
            }

    def unlock_share(self, share_id: str, password: str) -> dict | None:
        with self.lock:
            share = self._get_share(share_id)
            record = self._get_record(share["pdf_id"])
            if not verify_password(record, password):
                return None
            token = self._issue_token(share)
            self._save_state()
            return {"content_url": self._share_content_url(share_id, token)}

    def share_content_for_token(self, share_id: str, token: str) -> tuple[Path, str] | None:
        with self.lock:
            share = self._get_share(share_id)
            if not self._valid_token(share, token):
                return None
            record = self._get_record(share["pdf_id"])
            path = self.pdf_dir / f"{record['id']}.pdf"
            if not path.is_file():
                return None
            return path, record["name"]


class RequestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class PdfApplication:
    def __init__(
        self,
        store: PdfStore,
        static_dir: Path,
        public_mode: bool = False,
        public_base_url: str = "",
        owner_password: str = "",
        allowed_hosts: set[str] | None = None,
    ):
        self.store = store
        self.static_dir = static_dir
        self.public_mode = public_mode
        self.public_base_url = public_base_url.rstrip("/")
        self.owner_password = owner_password
        self.allowed_hosts = {host.lower() for host in (allowed_hosts or set())}
        self.allowed_hosts.update({"127.0.0.1", "localhost"})
        if self.public_mode:
            parsed_url = urlsplit(self.public_base_url)
            if parsed_url.scheme != "https" or not parsed_url.hostname:
                raise RuntimeError("PUBLIC_BASE_URL must be an HTTPS URL")
            if len(self.owner_password) < 8:
                raise RuntimeError("OWNER_PASSWORD must be at least 8 characters")
            self.allowed_hosts.add(parsed_url.hostname.lower())

    def __call__(self, environ, start_response):
        try:
            status, headers, body = self._dispatch(environ)
        except RequestError as error:
            status, headers, body = self._json_response(
                error.status, {"error": error.message}
            )
        except KeyError:
            status, headers, body = self._json_response(404, {"error": "Not found"})
        start_response(status, headers)
        return body

    def _dispatch(self, environ):
        if not self._allowed_host(environ):
            raise RequestError(403, "Unexpected host")
        method = environ.get("REQUEST_METHOD", "GET").upper()
        path = environ.get("PATH_INFO", "")
        query = parse_qs(environ.get("QUERY_STRING", ""))
        if method == "GET":
            return self._get(path, query, environ)
        if method == "POST":
            return self._post(path, query, environ)
        raise RequestError(405, "Method not allowed")

    def _allowed_host(self, environ) -> bool:
        host = environ.get("HTTP_HOST", "").split(":", 1)[0].strip().lower()
        return host in self.allowed_hosts

    def _get(self, path: str, query: dict, environ) -> tuple:
        if path in STATIC_FILES:
            return self._static_response(path)
        if path == "/api/config":
            return self._json_response(200, {"public_mode": self.public_mode})
        if path == "/api/pdfs":
            self._require_owner(environ)
            return self._json_response(200, {"pdfs": self.store.list_pdfs()})
        share_match = re.fullmatch(r"/s/([a-f0-9]+)", path)
        if share_match:
            if not self.store.share_exists(share_match.group(1)):
                raise RequestError(404, "Share link not found")
            return self._named_static_response("share.html", "text/html; charset=utf-8")
        pdf_match = re.fullmatch(r"/api/pdfs/([a-f0-9]+)/content", path)
        if pdf_match:
            token = query.get("token", [""])[0]
            authorized = self.store.content_for_token(pdf_match.group(1), token)
            if authorized is None:
                raise RequestError(403, "A valid access token is required")
            return self._pdf_response(*authorized, environ)
        share_match = re.fullmatch(r"/api/share/([a-f0-9]+)/content", path)
        if share_match:
            token = query.get("token", [""])[0]
            authorized = self.store.share_content_for_token(share_match.group(1), token)
            if authorized is None:
                raise RequestError(403, "A valid access token is required")
            return self._pdf_response(*authorized, environ)
        raise RequestError(404, "Not found")

    def _post(self, path: str, query: dict, environ) -> tuple:
        if environ.get("HTTP_X_LOCAL_PDF_APP") != "1":
            raise RequestError(403, "Local API header required")
        if path == "/api/pdfs":
            self._require_owner(environ)
            return self._upload_pdf(query, environ)
        pdf_match = re.fullmatch(r"/api/pdfs/([a-f0-9]+)/(open|unlock|share)", path)
        if pdf_match:
            self._require_owner(environ)
            pdf_id, action = pdf_match.groups()
            if action == "open":
                return self._json_response(200, self.store.open_pdf(pdf_id))
            if action == "unlock":
                payload = self._unlock_pdf(pdf_id, environ)
                if payload is None:
                    raise RequestError(401, "Incorrect password")
                return self._json_response(200, payload)
            share = self.store.create_share(pdf_id)
            return self._json_response(
                201,
                {
                    "share_id": share["id"],
                    "url": self._share_url(share["id"], environ),
                },
            )
        share_match = re.fullmatch(r"/api/share/([a-f0-9]+)/(open|unlock)", path)
        if share_match:
            share_id, action = share_match.groups()
            if action == "open":
                return self._json_response(200, self.store.open_share(share_id))
            payload = self._unlock_share(share_id, environ)
            if payload is None:
                raise RequestError(401, "Incorrect password")
            return self._json_response(200, payload)
        raise RequestError(404, "Not found")

    def _require_owner(self, environ) -> None:
        if not self.public_mode:
            return
        provided = unquote(environ.get("HTTP_X_OWNER_PASSWORD", ""))
        expected = self.owner_password
        if not provided or not hmac.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            raise RequestError(403, "Owner password required")

    def _share_url(self, share_id: str, environ) -> str:
        if self.public_mode:
            return f"{self.public_base_url}/s/{share_id}"
        scheme = environ.get("wsgi.url_scheme", "http")
        host = environ.get("HTTP_HOST", "127.0.0.1")
        return f"{scheme}://{host}/s/{share_id}"

    def _read_body(self, environ, max_bytes: int) -> bytes:
        length_value = environ.get("CONTENT_LENGTH")
        if length_value in (None, ""):
            raise RequestError(411, "Content-Length required")
        try:
            length = int(length_value)
        except ValueError:
            raise RequestError(400, "Invalid Content-Length") from None
        if length <= 0:
            raise RequestError(400, "Empty request body")
        if length > max_bytes:
            raise RequestError(413, "Request body too large")
        body = environ["wsgi.input"].read(length)
        if len(body) != length:
            raise RequestError(400, "Incomplete request body")
        return body

    def _read_json_password(self, environ) -> str:
        body = self._read_body(environ, 4096)
        try:
            payload = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise RequestError(400, "Invalid JSON body") from None
        if not isinstance(payload, dict) or not isinstance(payload.get("password"), str):
            raise RequestError(400, "Password required")
        return payload["password"]

    def _upload_pdf(self, query: dict, environ) -> tuple:
        content = self._read_body(environ, MAX_PDF_BYTES)
        encoded_password = environ.get("HTTP_X_PDF_PASSWORD")
        if encoded_password is None:
            raise RequestError(400, "Password required")
        password = unquote(encoded_password)
        filename = query.get("name", ["document.pdf"])[0]
        try:
            record = self.store.create_pdf(filename, password, content)
        except ValueError as error:
            raise RequestError(400, str(error)) from None
        return self._json_response(201, record)

    def _unlock_pdf(self, pdf_id: str, environ) -> dict | None:
        return self.store.unlock_pdf(pdf_id, self._read_json_password(environ))

    def _unlock_share(self, share_id: str, environ) -> dict | None:
        return self.store.unlock_share(share_id, self._read_json_password(environ))

    def _status_line(self, status_code: int) -> str:
        return f"{status_code} {HTTPStatus(status_code).phrase}"

    def _bytes_response(
        self, status_code: int, content_type: str, body: bytes, extra_headers=None
    ) -> tuple:
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            ("X-Content-Type-Options", "nosniff"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        return self._status_line(status_code), headers, [body]

    def _json_response(self, status_code: int, payload: dict) -> tuple:
        body = json.dumps(payload).encode("utf-8")
        return self._bytes_response(
            status_code,
            "application/json; charset=utf-8",
            body,
            [("Cache-Control", "no-store")],
        )

    def _static_response(self, path: str) -> tuple:
        filename, content_type = STATIC_FILES[path]
        return self._named_static_response(filename, content_type)

    def _named_static_response(self, filename: str, content_type: str) -> tuple:
        body = (self.static_dir / filename).read_bytes()
        return self._bytes_response(
            200,
            content_type,
            body,
            [
                ("Cache-Control", "no-cache"),
                ("Content-Security-Policy", CONTENT_SECURITY_POLICY),
            ],
        )

    def _pdf_response(self, path: Path, filename: str, environ) -> tuple:
        size = path.stat().st_size
        try:
            byte_range = parse_byte_range(environ.get("HTTP_RANGE"), size)
        except ValueError:
            return self._bytes_response(
                416,
                "application/pdf",
                b"",
                [
                    ("Content-Range", f"bytes */{size}"),
                    ("Cache-Control", "no-store"),
                ],
            )
        if byte_range is None:
            status_code = 200
            start, end = 0, max(size - 1, 0)
        else:
            status_code = 206
            start, end = byte_range
        length = end - start + 1 if size else 0
        headers = [
            ("Content-Type", "application/pdf"),
            ("Content-Length", str(length)),
            ("Content-Disposition", content_disposition(filename)),
            ("Accept-Ranges", "bytes"),
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
        ]
        if status_code == 206:
            headers.append(("Content-Range", f"bytes {start}-{end}/{size}"))
        return self._status_line(status_code), headers, file_chunks(path, start, length)


class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class QuietWSGIRequestHandler(WSGIRequestHandler):
    def log_message(self, format_string: str, *args) -> None:
        return


def create_server(host: str, port: int, application: PdfApplication) -> WSGIServer:
    return make_server(
        host,
        port,
        application,
        server_class=ThreadingWSGIServer,
        handler_class=QuietWSGIRequestHandler,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Local PDF vault")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--data-dir", type=Path, default=Path("data"))
    args = parser.parse_args()
    store = PdfStore(args.data_dir)
    static_dir = Path(__file__).resolve().parent / "static"
    application = PdfApplication(store, static_dir)
    server = create_server("127.0.0.1", args.port, application)
    print(f"Local PDF Vault running at http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
