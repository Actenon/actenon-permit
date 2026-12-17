"""Replay stores for proof verification."""

from __future__ import annotations

import os
import sqlite3
import stat
import threading
from pathlib import Path


class MemoryReplayStore:
    name = "memory"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used: set[str] = set()

    def claim(self, proof_key: str) -> bool:
        with self._lock:
            if proof_key in self._used:
                return False
            self._used.add(proof_key)
            return True


class SqliteReplayStore:
    name = "sqlite"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
        except FileExistsError:
            pass
        else:
            os.close(fd)

        file_stat = self.path.stat(follow_symlinks=False)
        if (
            not stat.S_ISREG(file_stat.st_mode)
            or (hasattr(os, "getuid") and file_stat.st_uid != os.getuid())
            or stat.S_IMODE(file_stat.st_mode) & 0o077
        ):
            raise PermissionError(f"replay database must be a private file owned by this user: {self.path}")

        with sqlite3.connect(self.path, timeout=30) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS used_proofs (proof_key TEXT PRIMARY KEY)"
            )

    def claim(self, proof_key: str) -> bool:
        with sqlite3.connect(self.path, timeout=30) as connection:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO used_proofs (proof_key) VALUES (?)",
                (proof_key,),
            )
            return cursor.rowcount == 1
