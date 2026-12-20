from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

MAX_PDF_BYTES = 25 * 1024 * 1024
PASSWORD_ITERATIONS = 210_000
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
}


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


def detect_lan_ip() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 80))
            address = ipaddress.ip_address(sock.getsockname()[0])
        except (OSError, ValueError) as error:
            raise RuntimeError("Could not detect a local network address") from error
    if not address.is_private or address.is_loopback:
        raise RuntimeError("No private local network address was found")
    return str(address)


class PdfStore:
    def __init__(self, data_dir: Path, token_ttl: float = 120):
        self.data_dir = data_dir
        self.pdf_dir = data_dir / "pdfs"
        self.index_path = data_dir / "index.json"
        self.token_ttl = token_ttl
        self.lock = threading.RLock()
        self.pdf_dir.mkdir(parents=True, exist_ok=True)
        self.records = self._load_records()

    def _load_records(self) -> dict[str, dict]:
        if not self.index_path.exists():
            return {}
        with self.index_path.open("r", encoding="utf-8") as file:
            records = json.load(file)
        if not isinstance(records, dict):
            raise ValueError("Invalid PDF index")
        return records

    def _save_records(self) -> None:
        temporary_path = self.index_path.with_name(self.index_path.name + ".tmp")
        with temporary_path.open("w", encoding="utf-8") as file:
            json.dump(self.records, file, indent=2)
        temporary_path.replace(self.index_path)

    @staticmethod
    def _public_record(record: dict) -> dict:
        return {
            "id": record["id"],
            "name": record["name"],
            "opened": record["opened"],
            "created_at": record["created_at"],
        }

    def _get_record(self, pdf_id: str) -> dict:
        try:
            return self.records[pdf_id]
        except KeyError:
            raise KeyError(pdf_id) from None

    def _issue_token(self, record: dict) -> str:
        token = secrets.token_urlsafe(32)
        record["access_token_hash"] = hashlib.sha256(token.encode("utf-8")).hexdigest()
        record["access_token_expires"] = time.time() + self.token_ttl
        return token

    @staticmethod
    def _content_url(pdf_id: str, token: str) -> str:
        return f"/api/pdfs/{pdf_id}/content?{urlencode({'token': token})}"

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
            self._save_records()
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
                self._save_records()
                return {"requires_password": True}
            record["opened"] = True
            token = self._issue_token(record)
            self._save_records()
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
            self._save_records()
            return {"content_url": self._content_url(pdf_id, token)}

    def content_for_token(self, pdf_id: str, token: str) -> tuple[Path, str] | None:
        with self.lock:
            record = self._get_record(pdf_id)
            expected_hash = record.get("access_token_hash")
            expires = float(record.get("access_token_expires", 0.0))
            if not expected_hash or not token or time.time() >= expires:
                return None
            actual_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(actual_hash, expected_hash):
                return None
            path = self.pdf_dir / f"{pdf_id}.pdf"
            if not path.is_file():
                return None
            return path, record["name"]


class RequestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class PdfRequestHandler(BaseHTTPRequestHandler):
    server_version = "LocalPdfVault/1.0"
    sys_version = ""

    def log_message(self, format_string: str, *args) -> None:
        return

    def is_allowed_host(self) -> bool:
        host = self.headers.get("Host", "").split(":", 1)[0].strip().lower()
        return host in {"127.0.0.1", "localhost", self.server.host}

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not self.is_allowed_host():
            self.send_json(403, {"error": "Unexpected host"})
            return
        parsed = urlsplit(self.path)
        if parsed.path in STATIC_FILES:
            self._serve_static(parsed.path)
            return
        if parsed.path == "/api/pdfs":
            self.send_json(200, {"pdfs": self.server.store.list_pdfs()})
            return
        match = re.fullmatch(r"/api/pdfs/([a-f0-9]+)/content", parsed.path)
        if match:
            try:
                token = parse_qs(parsed.query).get("token", [""])[0]
                self._serve_pdf(match.group(1), token)
            except KeyError:
                self.send_json(404, {"error": "PDF not found"})
            return
        self.send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self.is_allowed_host():
            self.send_json(403, {"error": "Unexpected host"})
            return
        if self.headers.get("X-Local-Pdf-App") != "1":
            self.send_json(403, {"error": "Local API header required"})
            return
        parsed = urlsplit(self.path)
        try:
            if parsed.path == "/api/pdfs":
                self._upload_pdf(parsed)
                return
            match = re.fullmatch(r"/api/pdfs/([a-f0-9]+)/(open|unlock)", parsed.path)
            if match is None:
                self.send_json(404, {"error": "Not found"})
                return
            pdf_id, action = match.groups()
            if action == "open":
                payload = self.server.store.open_pdf(pdf_id)
            else:
                payload = self._unlock_pdf(pdf_id)
            if payload is None:
                self.send_json(401, {"error": "Incorrect password"})
            else:
                self.send_json(200, payload)
        except RequestError as error:
            self.send_json(error.status, {"error": error.message})
        except KeyError:
            self.send_json(404, {"error": "PDF not found"})

    def _serve_static(self, path: str) -> None:
        filename, content_type = STATIC_FILES[path]
        body = (self.server.static_dir / filename).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _upload_pdf(self, parsed) -> None:
        length_value = self.headers.get("Content-Length")
        if length_value is None:
            raise RequestError(411, "Content-Length required")
        try:
            length = int(length_value)
        except ValueError:
            raise RequestError(400, "Invalid Content-Length") from None
        if length <= 0:
            raise RequestError(400, "Empty upload")
        if length > MAX_PDF_BYTES:
            raise RequestError(413, "PDF exceeds the 25 MB limit")
        encoded_password = self.headers.get("X-Pdf-Password")
        if encoded_password is None:
            raise RequestError(400, "Password required")
        password = unquote(encoded_password)
        filename = parse_qs(parsed.query).get("name", ["document.pdf"])[0]
        content = self.rfile.read(length)
        if len(content) != length:
            raise RequestError(400, "Incomplete upload")
        try:
            record = self.server.store.create_pdf(filename, password, content)
        except ValueError as error:
            raise RequestError(400, str(error)) from None
        self.send_json(201, record)

    def _unlock_pdf(self, pdf_id: str) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise RequestError(400, "Invalid Content-Length") from None
        if length <= 0 or length > 4096:
            raise RequestError(400, "Invalid request body")
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise RequestError(400, "Invalid JSON body") from None
        if not isinstance(payload, dict) or not isinstance(payload.get("password"), str):
            raise RequestError(400, "Password required")
        return self.server.store.unlock_pdf(pdf_id, payload["password"])

    def _serve_pdf(self, pdf_id: str, token: str) -> None:
        authorized = self.server.store.content_for_token(pdf_id, token)
        if authorized is None:
            self.send_json(403, {"error": "A valid access token is required"})
            return
        path, filename = authorized
        size = path.stat().st_size
        try:
            byte_range = parse_byte_range(self.headers.get("Range"), size)
        except ValueError:
            self.send_response(416)
            self.send_header("Content-Range", f"bytes */{size}")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if byte_range is None:
            status = 200
            start, end = 0, max(size - 1, 0)
        else:
            status = 206
            start, end = byte_range
        length = end - start + 1 if size else 0
        self.send_response(status)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Disposition", self._content_disposition(filename))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        try:
            with path.open("rb") as file:
                file.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = file.read(min(65536, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            return

    @staticmethod
    def _content_disposition(filename: str) -> str:
        ascii_name = filename.encode("ascii", "ignore").decode("ascii")
        ascii_name = ascii_name.replace('"', "").replace("\\", "") or "document.pdf"
        return f"inline; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename)}"


class PdfHttpServer(ThreadingHTTPServer):
    def __init__(self, address: tuple[str, int], store: PdfStore, static_dir: Path):
        self.store = store
        self.static_dir = static_dir
        self.host = address[0]
        super().__init__(address, PdfRequestHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Local PDF vault")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--data-dir", type=Path, default=Path("data"))
    parser.add_argument(
        "--lan",
        action="store_true",
        help="Bind to the detected private LAN address for same-Wi-Fi phone access",
    )
    args = parser.parse_args()
    if args.lan:
        try:
            host = detect_lan_ip()
        except RuntimeError as error:
            parser.error(str(error))
    else:
        host = "127.0.0.1"
    store = PdfStore(args.data_dir)
    static_dir = Path(__file__).resolve().parent / "static"
    server = PdfHttpServer((host, args.port), store, static_dir)
    print(f"Local PDF Vault running at http://{host}:{server.server_port}", flush=True)
    if args.lan:
        print("Use this address on devices connected to the same local network.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
