#sys: Tells whether the program was packaged
import sys

#Path: Builds file locations that work on Windows/Linux
from pathlib import Path

#frozen: Packaged program that unpacks its pages elsewhere/keeps data beside itself
if getattr(sys, "frozen", False):
    BASE_DIR, DATA_DIR = Path(sys._MEIPASS), Path(sys.executable).parent
else:
    BASE_DIR = DATA_DIR = Path(__file__).parent

#DB_PATH, UPLOAD_PATH: Scan the database and a copy of the uploaded log
DB_PATH = DATA_DIR / "scan_results.db"
UPLOAD_PATH = DATA_DIR / "uploaded.log"

#ALLOWED_EXTENSIONS: Allows only certain file types to be uploaded
ALLOWED_EXTENSIONS = {".log", ".txt"}

#MAX_UPLOAD: Largest upload accepted: 20 MB
MAX_UPLOAD = 20 * 1024 * 1024

#BRUTE_FORCE_THRESHOLD: Failed logins in a log before an IP is then flagged
BRUTE_FORCE_THRESHOLD = 3

#PORT: Where the website listens on this computer
PORT = 5000
