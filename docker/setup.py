"""Generate private local Compose credentials once. Never overwrite an existing file."""
import os
from pathlib import Path
import secrets

if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / ".env"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("Root .env already exists. Verify its keys using .env.example.")
    else:
        with os.fdopen(fd, "w", encoding="ascii") as out:
            for key in ("SENTINEL_DB_ADMIN", "SENTINEL_DB_APP"):
                print(f"{key}={secrets.token_hex(32)}", file=out)
        print("Created local development credentials in root .env")
