# Local PDF Vault

A dependency-free web app for PDFs. It can run locally on your phone or be deployed publicly for online share links. The first open is unrestricted; later opens require the password chosen when the PDF was uploaded.

## Behavior

- Upload a PDF and choose a password with at least 8 characters.
- The first local open is free; later local opens require the password.
- Create a share link for one recipient. That recipient's first open is free; later opens of the same link require the PDF password.
- Create a separate share link for each recipient so each person gets their own first-open access.
- Open state, share state, and password hashes persist across restarts.

## Run locally

Requires Python 3.11 or newer. No packages need to be installed.

```bash
python3 app.py
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000).

Optional arguments:

```bash
python3 app.py --port 8080 --data-dir ./data
```

The local server binds only to `127.0.0.1`.

## Online sharing on PythonAnywhere

Online share links require public HTTPS hosting. [PythonAnywhere's free plan](https://help.pythonanywhere.com/pages/FreeAccountsFeatures/) supports WSGI apps with persistent storage. Its free web app expires after one month and needs to be renewed.

1. Create a free PythonAnywhere account and a manually configured WSGI web app.
2. Clone this repository into your home directory, for example `/home/<username>/med-setu`.
3. In the web app's Python configuration, set the WSGI file to `/home/<username>/med-setu/wsgi.py`.
4. Immediately after `import os` in `wsgi.py`, add these lines with your own values:

```python
os.environ["PUBLIC_BASE_URL"] = "https://<username>.pythonanywhere.com"
os.environ["OWNER_PASSWORD"] = "<your-owner-password>"
os.environ["DATA_DIR"] = "/home/<username>/med-setu/data"
```

5. Reload the web app.
6. Open `https://<username>.pythonanywhere.com`, enter the owner password, upload a PDF, select **Share**, and copy the link for one recipient.

The owner password protects management features in public mode. It is separate from the password chosen for each PDF. Keep the owner password secret.

## Test

```bash
python3 -m unittest discover -s tests -v
```

## Data and security

Uploaded PDFs and the `index.json` state file are stored in `data/`, which is gitignored. PDF passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, not plaintext.

This app provides a convenience password gate for repeat opens. It is not DRM: PDFs are stored unencrypted, and anyone who can copy the stored files or exported PDFs can remove the gate. Use full-disk encryption or OS-level access controls if the files need stronger protection.
