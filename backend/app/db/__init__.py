"""SQLite ulanishi. Barcha so'rovlar parametrlangan (?) — SQL injection'ga qarshi."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .rbac_seed import seed_rbac

SCHEMA = Path(__file__).with_name("schema.sql")


class Database:
    def __init__(self, file: str):
        if file != ":memory:":
            Path(file).parent.mkdir(parents=True, exist_ok=True)
        # FastAPI marshrutlari async — barcha so'rovlar bitta event-loop oqimida bajariladi
        self.conn = sqlite3.connect(file, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        if file != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA.read_text(encoding="utf-8-sig"))
        self._depth = 0
        seed_rbac(self)

    def get(self, sql: str, *params):
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row else None

    def all(self, sql: str, *params) -> list[dict]:
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def run(self, sql: str, *params) -> sqlite3.Cursor:
        return self.conn.execute(sql, params)

    def exec(self, sql: str) -> None:
        self.conn.executescript(sql)

    @contextmanager
    def tx(self):
        """Ichma-ich chaqirilsa ham bitta tranzaksiya."""
        if self._depth == 0:
            self.conn.execute("BEGIN IMMEDIATE")
        self._depth += 1
        try:
            yield self
        except BaseException:
            self._depth -= 1
            if self._depth == 0:
                self.conn.execute("ROLLBACK")
            raise
        else:
            self._depth -= 1
            if self._depth == 0:
                self.conn.execute("COMMIT")

    def close(self) -> None:
        self.conn.close()
