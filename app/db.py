"""SQLite history store (stdlib only). One short-lived connection per call = thread-safe."""
from __future__ import annotations

import json
import os
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone

from .schemas import AnalysisResult


def db_path() -> str:
    return os.environ.get("PHISHGUARD_DB", "phishguard.db")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(db_path())
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with closing(_conn()) as c, c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at TEXT NOT NULL,
                 input_type TEXT NOT NULL,
                 input_preview TEXT NOT NULL,
                 verdict TEXT NOT NULL,
                 risk_score INTEGER NOT NULL,
                 result_json TEXT NOT NULL)"""
        )


def save(result: AnalysisResult, text: str) -> int:
    with closing(_conn()) as c, c:
        cur = c.execute(
            "INSERT INTO history (created_at, input_type, input_preview, verdict, risk_score, result_json) VALUES (?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), result.input_type, text.strip()[:200],
             result.verdict, result.risk_score, result.model_dump_json()),
        )
        return cur.lastrowid


def history(limit: int = 50, offset: int = 0, verdict: str | None = None) -> list[dict]:
    q, args = "SELECT id, created_at, input_type, input_preview, verdict, risk_score FROM history", []
    if verdict:
        q += " WHERE verdict = ?"
        args.append(verdict)
    q += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    with closing(_conn()) as c:
        return [dict(r) for r in c.execute(q, args)]


def clear_history() -> int:
    """Delete every history row; returns how many were deleted."""
    with closing(_conn()) as c, c:
        return c.execute("DELETE FROM history").rowcount


def get_entry(entry_id: int) -> dict | None:
    with closing(_conn()) as c:
        r = c.execute("SELECT * FROM history WHERE id = ?", (entry_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["result"] = json.loads(d.pop("result_json"))
    return d


def stats() -> dict:
    with closing(_conn()) as c:
        rows = c.execute("SELECT input_type, verdict, risk_score, result_json FROM history").fetchall()
    total = len(rows)
    buckets = [0] * 5  # 0-19, 20-39, 40-59, 60-79, 80-100
    indicators: Counter = Counter()
    for r in rows:
        buckets[min(r["risk_score"] // 20, 4)] += 1
        for f in json.loads(r["result_json"])["findings"]:
            indicators[f["indicator"]] += 1
    return {
        "total_analyses": total,
        "by_verdict": {v: sum(1 for r in rows if r["verdict"] == v) for v in ("safe", "suspicious", "malicious")},
        "by_input_type": dict(Counter(r["input_type"] for r in rows)),
        "average_risk_score": round(sum(r["risk_score"] for r in rows) / total, 1) if total else 0,
        "risk_distribution": [{"range": lbl, "count": n} for lbl, n in zip(["0-19", "20-39", "40-59", "60-79", "80-100"], buckets)],
        "top_indicators": [{"indicator": k, "count": v} for k, v in indicators.most_common(10)],
    }
