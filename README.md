# Local PDF Vault

A dependency-free local web app for PDFs. The first open is unrestricted; later opens require the password chosen when the PDF was uploaded.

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

By default, the server binds only to `127.0.0.1`.

## Phone access on the same Wi-Fi

On the computer running the app, start LAN mode:

```bash
python3 app.py --lan
```

The command prints an address such as `http://192.168.1.50:8000`. Open that exact address in your phone's browser. Both devices must be connected to the same local network, and your firewall may ask to allow Python on private networks.

`--lan` binds only to the detected private LAN address, not to all interfaces. Without `--lan`, the app remains localhost-only.

## Test

```bash
python3 -m unittest discover -s tests -v
```

## Data and security

Uploaded PDFs and the `index.json` state file are stored in `data/`, which is gitignored. Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, not plaintext.

This app provides a convenience password gate for repeat opens in the local app. It is not DRM: PDFs are stored unencrypted, and anyone who can copy the stored files or exported PDFs can remove the gate. Use full-disk encryption or OS-level access controls if the files need stronger protection. LAN mode is reachable by other devices on your local network; use it only on a trusted network.
