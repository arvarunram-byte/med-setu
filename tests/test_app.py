import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from app import PdfHttpServer, PdfStore, detect_lan_ip, parse_byte_range

PDF_CONTENT = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
PASSWORD = "correct-horse"


def token_from_url(url):
    return parse_qs(urlsplit(url).query)["token"][0]


class PdfStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.temporary_directory.name)
        self.store = PdfStore(self.data_dir)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def create_pdf(self):
        return self.store.create_pdf("sample.pdf", PASSWORD, PDF_CONTENT)

    def test_first_open_then_repeat_open_requires_password(self):
        record = self.create_pdf()
        pdf_id = record["id"]

        first_open = self.store.open_pdf(pdf_id)
        self.assertFalse(first_open["requires_password"])
        first_token = token_from_url(first_open["content_url"])

        second_open = self.store.open_pdf(pdf_id)
        self.assertTrue(second_open["requires_password"])
        self.assertIsNone(self.store.content_for_token(pdf_id, first_token))
        self.assertIsNone(self.store.unlock_pdf(pdf_id, "wrong-password"))

        unlocked = self.store.unlock_pdf(pdf_id, PASSWORD)
        unlocked_token = token_from_url(unlocked["content_url"])
        path, filename = self.store.content_for_token(pdf_id, unlocked_token)
        self.assertEqual(path.read_bytes(), PDF_CONTENT)
        self.assertEqual(filename, "sample.pdf")

    def test_open_state_persists_across_restarts(self):
        record = self.create_pdf()
        self.store.open_pdf(record["id"])

        reloaded_store = PdfStore(self.data_dir)
        self.assertTrue(reloaded_store.list_pdfs()[0]["opened"])
        self.assertTrue(reloaded_store.open_pdf(record["id"])["requires_password"])

    def test_expired_token_cannot_open_pdf(self):
        record = self.create_pdf()
        self.store.token_ttl = -1
        first_open = self.store.open_pdf(record["id"])
        token = token_from_url(first_open["content_url"])

        self.assertIsNone(self.store.content_for_token(record["id"], token))

    def test_upload_validation(self):
        with self.assertRaises(ValueError):
            self.store.create_pdf("short.pdf", "short", PDF_CONTENT)
        with self.assertRaises(ValueError):
            self.store.create_pdf("not-pdf.pdf", PASSWORD, b"not a pdf")


class ByteRangeTests(unittest.TestCase):
    def test_range_parsing(self):
        size = len(PDF_CONTENT)
        self.assertIsNone(parse_byte_range(None, size))
        self.assertEqual(parse_byte_range("bytes=0-4", size), (0, 4))
        self.assertEqual(parse_byte_range("bytes=-5", size), (size - 5, size - 1))
        self.assertEqual(parse_byte_range("bytes=5-", size), (5, size - 1))

    def test_invalid_range(self):
        with self.assertRaises(ValueError):
            parse_byte_range("bytes=999-1000", len(PDF_CONTENT))
        with self.assertRaises(ValueError):
            parse_byte_range("items=0-4", len(PDF_CONTENT))


class LanDetectionTests(unittest.TestCase):
    @patch("app.socket.socket")
    def test_detects_private_lan_address(self, socket_mock):
        sock = socket_mock.return_value.__enter__.return_value
        sock.getsockname.return_value = ("192.168.1.50", 54321)

        self.assertEqual(detect_lan_ip(), "192.168.1.50")
        sock.connect.assert_called_once_with(("192.0.2.1", 80))

    @patch("app.socket.socket")
    def test_rejects_public_address(self, socket_mock):
        sock = socket_mock.return_value.__enter__.return_value
        sock.getsockname.return_value = ("8.8.8.8", 54321)

        with self.assertRaises(RuntimeError):
            detect_lan_ip()

    @patch("app.socket.socket")
    def test_rejects_loopback_address(self, socket_mock):
        sock = socket_mock.return_value.__enter__.return_value
        sock.getsockname.return_value = ("127.0.0.1", 54321)

        with self.assertRaises(RuntimeError):
            detect_lan_ip()


class PdfServerTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.store = PdfStore(Path(self.temporary_directory.name))
        static_dir = Path(__file__).resolve().parents[1] / "static"
        self.server = PdfHttpServer(("127.0.0.1", 0), self.store, static_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.opener = build_opener(ProxyHandler({}))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temporary_directory.cleanup()

    def request(self, path, method="GET", body=None, headers=None):
        request = Request(
            self.base_url + path,
            data=body,
            method=method,
            headers=headers or {},
        )
        return self.opener.open(request, timeout=5)

    def post_json(self, path, payload):
        return self.request(
            path,
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers={
                "X-Local-Pdf-App": "1",
                "Content-Type": "application/json",
            },
        )

    def upload_pdf(self, content=PDF_CONTENT, include_local_header=True):
        headers = {"X-Pdf-Password": quote(PASSWORD, safe="")}
        if include_local_header:
            headers["X-Local-Pdf-App"] = "1"
        return self.request(
            "/api/pdfs?name=sample.pdf",
            method="POST",
            body=content,
            headers=headers,
        )

    def test_index_upload_open_and_unlock_flow(self):
        with self.request("/") as response:
            self.assertEqual(response.status, 200)
            self.assertIn("Local PDF Vault", response.read().decode("utf-8"))

        with self.upload_pdf() as response:
            self.assertEqual(response.status, 201)
            record = json.load(response)
        pdf_id = record["id"]

        with self.request("/api/pdfs") as response:
            payload = json.load(response)
        self.assertEqual(len(payload["pdfs"]), 1)
        self.assertFalse(payload["pdfs"][0]["opened"])

        with self.request(
            f"/api/pdfs/{pdf_id}/open",
            method="POST",
            body=b"",
            headers={"X-Local-Pdf-App": "1"},
        ) as response:
            first_open = json.load(response)
        self.assertFalse(first_open["requires_password"])

        with self.request(
            first_open["content_url"], headers={"Range": "bytes=0-4"}
        ) as response:
            self.assertEqual(response.status, 206)
            self.assertEqual(response.read(), PDF_CONTENT[:5])
            self.assertEqual(
                response.headers["Content-Range"],
                f"bytes 0-4/{len(PDF_CONTENT)}",
            )
            self.assertEqual(response.headers["Cache-Control"], "no-store")

        with self.request(
            f"/api/pdfs/{pdf_id}/open",
            method="POST",
            body=b"",
            headers={"X-Local-Pdf-App": "1"},
        ) as response:
            second_open = json.load(response)
        self.assertTrue(second_open["requires_password"])

        with self.assertRaises(HTTPError) as wrong_password:
            self.post_json(f"/api/pdfs/{pdf_id}/unlock", {"password": "wrong-password"})
        self.assertEqual(wrong_password.exception.code, 401)
        wrong_password.exception.close()

        with self.post_json(
            f"/api/pdfs/{pdf_id}/unlock", {"password": PASSWORD}
        ) as response:
            unlocked = json.load(response)

        with self.request(unlocked["content_url"]) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), PDF_CONTENT)
            self.assertEqual(response.headers["Content-Type"], "application/pdf")

    def test_upload_requires_local_header_and_pdf_content(self):
        with self.assertRaises(HTTPError) as missing_header:
            self.upload_pdf(include_local_header=False)
        self.assertEqual(missing_header.exception.code, 403)
        missing_header.exception.close()

        with self.assertRaises(HTTPError) as invalid_pdf:
            self.upload_pdf(content=b"not a pdf")
        self.assertEqual(invalid_pdf.exception.code, 400)
        invalid_pdf.exception.close()

    def test_rejects_unexpected_host_header(self):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=5
        )
        connection.request("GET", "/", headers={"Host": "evil.example"})
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        response.read()
        connection.close()


if __name__ == "__main__":
    unittest.main()
