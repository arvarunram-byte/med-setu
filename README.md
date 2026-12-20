# Local PDF Vault

A dependency-free, localhost-only web app for PDFs. The first open is unrestricted; later opens require the password chosen when the PDF was uploaded.

## Behavior

1. Upload a PDF and choose a password with at least 8 characters.
2. Select **Open** for the first time to view the PDF without a password prompt.
3. Select **Open** again to require the password. The correct password unlocks the viewer.
4. Open state and password hashes persist across server restarts.

## Run

Requires Python 3.11 or newer. No packages need to be installed.

```bash
python3 app.py
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000).

Optional arguments:

```bash
python3 app.py --port 8080 --data-dir ./data
```

The server binds only to `127.0.0.1`; there is no option to expose it on another interface.

## Test

```bash
python3 -m unittest discover -s tests -v
```

## Data and security

Uploaded PDFs and the `index.json` state file are stored in `data/`, which is gitignored. Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, not plaintext.

This app provides a convenience password gate for repeat opens in the local app. It is not DRM: PDFs are stored unencrypted, and anyone who can copy the stored files or exported PDFs can remove the gate. Use full-disk encryption or OS-level access controls if the files need stronger protection.
