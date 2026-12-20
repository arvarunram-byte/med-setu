import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from app import PdfApplication, PdfStore, create_server, parse_byte_range

PDF_CONTENT = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
PASSWORD = "correct-horse"
OWNER_PASSWORD = "owner-secret"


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

    def test_share_links_have_independent_first_open_state(self):
        record = self.create_pdf()
        first_share = self.store.create_share(record["id"])
        second_share = self.store.create_share(record["id"])

        first_open = self.store.open_share(first_share["id"])
        second_open = self.store.open_share(second_share["id"])
        self.assertFalse(first_open["requires_password"])
        self.assertFalse(second_open["requires_password"])
        self.assertTrue(self.store.open_share(first_share["id"])["requires_password"])
        self.assertIsNone(self.store.unlock_share(first_share["id"], "wrong-password"))

        unlocked = self.store.unlock_share(first_share["id"], PASSWORD)
        token = token_from_url(unlocked["content_url"])
        path, filename = self.store.share_content_for_token(first_share["id"], token)
        self.assertEqual(path.read_bytes(), PDF_CONTENT)
        self.assertEqual(filename, "sample.pdf")

        reloaded_store = PdfStore(self.data_dir)
        self.assertTrue(reloaded_store.open_share(first_share["id"])["requires_password"])
        third_share = reloaded_store.create_share(record["id"])
        self.assertFalse(reloaded_store.open_share(third_share["id"])["requires_password"])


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


class ServerTestCase(unittest.TestCase):
    public_mode = False

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.store = PdfStore(Path(self.temporary_directory.name))
        static_dir = Path(__file__).resolve().parents[1] / "static"
        self.application = PdfApplication(
            self.store,
            static_dir,
            public_mode=self.public_mode,
            public_base_url="https://example.com" if self.public_mode else "",
            owner_password=OWNER_PASSWORD if self.public_mode else "",
        )
        self.server = create_server("127.0.0.1", 0, self.application)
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

    def post_empty(self, path, owner_password=None):
        headers = {"X-Local-Pdf-App": "1"}
        if owner_password is not None:
            headers["X-Owner-Password"] = quote(owner_password, safe="")
        return self.request(path, method="POST", body=b"", headers=headers)

    def post_json(self, path, payload, owner_password=None):
        headers = {
            "X-Local-Pdf-App": "1",
            "Content-Type": "application/json",
        }
        if owner_password is not None:
            headers["X-Owner-Password"] = quote(owner_password, safe="")
        return self.request(
            path,
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers=headers,
        )

    def upload_pdf(self, content=PDF_CONTENT, include_local_header=True, owner_password=None):
        headers = {"X-Pdf-Password": quote(PASSWORD, safe="")}
        if include_local_header:
            headers["X-Local-Pdf-App"] = "1"
        if owner_password is not None:
            headers["X-Owner-Password"] = quote(owner_password, safe="")
        return self.request(
            "/api/pdfs?name=sample.pdf",
            method="POST",
            body=content,
            headers=headers,
        )


class PdfServerTests(ServerTestCase):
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

        with self.post_empty(f"/api/pdfs/{pdf_id}/open") as response:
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

        with self.post_empty(f"/api/pdfs/{pdf_id}/open") as response:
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


class PublicPdfServerTests(ServerTestCase):
    public_mode = True

    def test_public_mode_requires_owner_for_management(self):
        with self.request("/api/config") as response:
            payload = json.load(response)
        self.assertTrue(payload["public_mode"])

        with self.assertRaises(HTTPError) as missing_owner:
            self.request("/api/pdfs")
        self.assertEqual(missing_owner.exception.code, 403)
        missing_owner.exception.close()

        with self.assertRaises(HTTPError) as missing_upload_owner:
            self.upload_pdf()
        self.assertEqual(missing_upload_owner.exception.code, 403)
        missing_upload_owner.exception.close()

        with self.assertRaises(HTTPError) as wrong_upload_owner:
            self.upload_pdf(owner_password="wrong-owner")
        self.assertEqual(wrong_upload_owner.exception.code, 403)
        wrong_upload_owner.exception.close()

        with self.upload_pdf(owner_password=OWNER_PASSWORD) as response:
            self.assertEqual(response.status, 201)
            record = json.load(response)

        with self.request(
            "/api/pdfs",
            headers={"X-Owner-Password": quote(OWNER_PASSWORD, safe="")},
        ) as response:
            payload = json.load(response)
        self.assertEqual(len(payload["pdfs"]), 1)
        self.assertEqual(payload["pdfs"][0]["id"], record["id"])

    def test_public_share_first_open_and_repeat_password(self):
        with self.upload_pdf(owner_password=OWNER_PASSWORD) as response:
            record = json.load(response)
        pdf_id = record["id"]

        with self.assertRaises(HTTPError) as missing_share_owner:
            self.post_empty(f"/api/pdfs/{pdf_id}/share")
        self.assertEqual(missing_share_owner.exception.code, 403)
        missing_share_owner.exception.close()

        with self.post_empty(
            f"/api/pdfs/{pdf_id}/share", owner_password=OWNER_PASSWORD
        ) as response:
            self.assertEqual(response.status, 201)
            share = json.load(response)
        share_id = share["share_id"]
        self.assertEqual(share["url"], f"https://example.com/s/{share_id}")

        with self.request(f"/s/{share_id}") as response:
            self.assertEqual(response.status, 200)
            self.assertIn("Shared PDF", response.read().decode("utf-8"))

        with self.post_empty(f"/api/share/{share_id}/open") as response:
            first_open = json.load(response)
        self.assertFalse(first_open["requires_password"])

        with self.request(
            first_open["content_url"], headers={"Range": "bytes=0-4"}
        ) as response:
            self.assertEqual(response.status, 206)
            self.assertEqual(response.read(), PDF_CONTENT[:5])

        with self.post_empty(f"/api/share/{share_id}/open") as response:
            second_open = json.load(response)
        self.assertTrue(second_open["requires_password"])

        with self.assertRaises(HTTPError) as wrong_password:
            self.post_json(f"/api/share/{share_id}/unlock", {"password": "wrong-password"})
        self.assertEqual(wrong_password.exception.code, 401)
        wrong_password.exception.close()

        with self.post_json(
            f"/api/share/{share_id}/unlock", {"password": PASSWORD}
        ) as response:
            unlocked = json.load(response)

        with self.request(unlocked["content_url"]) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), PDF_CONTENT)

        with self.post_empty(
            f"/api/pdfs/{pdf_id}/share", owner_password=OWNER_PASSWORD
        ) as response:
            second_share = json.load(response)
        with self.post_empty(f"/api/share/{second_share['share_id']}/open") as response:
            second_recipient_open = json.load(response)
        self.assertFalse(second_recipient_open["requires_password"])


if __name__ == "__main__":
    unittest.main()
