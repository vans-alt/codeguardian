import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ["LOCAL_INPROCESS"] = "true"
os.environ["ALLOW_LOCAL_REPOS"] = "true"
os.environ.setdefault("WORK_DIR", str(ROOT / "work-tests"))
os.environ.setdefault("LOCAL_DATA_DIR", str(ROOT / "data-tests"))
for key in ("AOAI_ENDPOINT", "SEARCH_ENDPOINT", "COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL", "FOUNDRY_PROJECT_ENDPOINT"):
    os.environ[key] = ""  # unit tests never call Azure

SEEDED = str(ROOT / "evaluation" / "seeded_repo")
