import os
from pathlib import Path

from app import PdfApplication, PdfStore

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR / "data")))
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "")
OWNER_PASSWORD = os.environ.get("OWNER_PASSWORD", "")

store = PdfStore(DATA_DIR)
application = PdfApplication(
    store,
    BASE_DIR / "static",
    public_mode=True,
    public_base_url=PUBLIC_BASE_URL,
    owner_password=OWNER_PASSWORD,
)
