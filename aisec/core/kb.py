"""Knowledge base: SQLite store for findings history, runs, proposals and the audit trail.

One file, no server. Every agent decision is written to ``events`` so the
platform keeps a full, queryable audit trail of what it did and why.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator

from aisec.core.models import Assessment, Finding, Proposal, Severity

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL,
    sources TEXT,
    summary TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    source TEXT, rule_id TEXT, title TEXT, severity INTEGER,
    resource TEXT, location TEXT, category TEXT,
    data TEXT NOT NULL,
    first_seen_run INTEGER, last_seen_run INTEGER,
    status TEXT DEFAULT 'open',          -- open | resolved | accepted-risk | vex-not-affected
    score INTEGER, priority TEXT, reasons TEXT
);
CREATE TABLE IF NOT EXISTS run_findings (
    run_id INTEGER, fingerprint TEXT, PRIMARY KEY (run_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER, fingerprint TEXT,
    title TEXT, policy_kind TEXT, destructive INTEGER,
    status TEXT, data TEXT NOT NULL,
    decided_by TEXT, decided_at REAL,
    UNIQUE (fingerprint, title)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, run_id INTEGER, agent TEXT, action TEXT, detail TEXT
);
"""


class KnowledgeBase:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.db:
            yield self.db

    # ---- runs -------------------------------------------------------------
    def start_run(self, sources: Iterable[str]) -> int:
        with self.tx() as db:
            cur = db.execute("INSERT INTO runs (started_at, sources) VALUES (?, ?)",
                             (time.time(), json.dumps(sorted(set(sources)))))
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, summary: dict) -> None:
        with self.tx() as db:
            db.execute("UPDATE runs SET finished_at = ?, summary = ? WHERE id = ?",
                       (time.time(), json.dumps(summary), run_id))

    def previous_run(self, run_id: int, sources: Iterable[str] | None = None) -> int | None:
        """Last finished run before ``run_id`` that covered the same sources."""
        rows = self.db.execute(
            "SELECT id, sources FROM runs WHERE id < ? AND finished_at IS NOT NULL ORDER BY id DESC",
            (run_id,)).fetchall()
        wanted = set(sources) if sources is not None else None
        for row in rows:
            if wanted is None or set(json.loads(row["sources"] or "[]")) & wanted:
                return int(row["id"])
        return None

    # ---- findings ---------------------------------------------------------
    def record_findings(self, run_id: int, findings: list[Finding]) -> None:
        with self.tx() as db:
            for f in findings:
                fp = f.fingerprint
                db.execute(
                    """INSERT INTO findings (fingerprint, source, rule_id, title, severity, resource, location,
                                             category, data, first_seen_run, last_seen_run, status)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')
                       ON CONFLICT(fingerprint) DO UPDATE SET
                           title = excluded.title, severity = excluded.severity, data = excluded.data,
                           last_seen_run = excluded.last_seen_run,
                           status = CASE WHEN findings.status = 'accepted-risk' THEN 'accepted-risk' ELSE 'open' END""",
                    (fp, f.source, f.rule_id, f.title, int(f.severity), f.resource, f.location, f.category,
                     json.dumps(f.to_dict()), run_id, run_id))
                db.execute("INSERT OR IGNORE INTO run_findings (run_id, fingerprint) VALUES (?, ?)", (run_id, fp))

    def mark_resolved(self, fingerprints: Iterable[str]) -> None:
        with self.tx() as db:
            db.executemany("UPDATE findings SET status = 'resolved' WHERE fingerprint = ? AND status = 'open'",
                           [(fp,) for fp in fingerprints])

    def save_assessments(self, assessments: list[Assessment]) -> None:
        with self.tx() as db:
            db.executemany("UPDATE findings SET score = ?, priority = ?, reasons = ? WHERE fingerprint = ?",
                           [(a.score, a.priority, json.dumps(a.reasons), a.fingerprint) for a in assessments])

    def run_fingerprints(self, run_id: int, sources: Iterable[str] | None = None) -> set[str]:
        rows = self.db.execute(
            "SELECT rf.fingerprint, f.source FROM run_findings rf JOIN findings f USING (fingerprint) WHERE rf.run_id = ?",
            (run_id,)).fetchall()
        wanted = set(sources) if sources is not None else None
        return {r["fingerprint"] for r in rows
                if wanted is None or r["source"].split(":")[0] in wanted or r["source"] in wanted}

    def get_finding(self, fingerprint: str) -> Finding | None:
        row = self.db.execute("SELECT data FROM findings WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return Finding.from_dict(json.loads(row["data"])) if row else None

    def open_findings(self, min_severity: Severity = Severity.INFO, statuses: tuple[str, ...] = ("open",)) -> list[Finding]:
        marks = ",".join("?" * len(statuses))
        rows = self.db.execute(f"SELECT data FROM findings WHERE status IN ({marks}) AND severity >= ? "
                               "ORDER BY severity DESC", (*statuses, int(min_severity))).fetchall()
        return [Finding.from_dict(json.loads(r["data"])) for r in rows]

    def set_status(self, fingerprint: str, status: str) -> None:
        with self.tx() as db:
            db.execute("UPDATE findings SET status = ? WHERE fingerprint = ?", (status, fingerprint))

    def accepted_risks(self) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT fingerprint FROM findings WHERE status = 'accepted-risk'")}

    # ---- proposals / approvals -------------------------------------------
    def save_proposal(self, run_id: int, p: Proposal) -> int:
        with self.tx() as db:
            existing = db.execute("SELECT id, status FROM proposals WHERE fingerprint = ? AND title = ?",
                                  (p.fingerprint, p.title)).fetchone()
            if existing:
                # keep human decisions; refresh the content otherwise
                if existing["status"] in ("approved", "rejected"):
                    p.status = existing["status"]
                db.execute("UPDATE proposals SET run_id = ?, data = ?, status = ? WHERE id = ?",
                           (run_id, json.dumps(p.__dict__), p.status, existing["id"]))
                return int(existing["id"])
            if p.policy:  # the same fix for several findings (e.g. one step shared by two attack paths): one proposal
                for row in db.execute("SELECT id, data FROM proposals WHERE policy_kind = ? AND fingerprint != ? "
                                      "AND status = 'pending-approval'", (p.policy_kind, p.fingerprint)).fetchall():
                    data = json.loads(row["data"])
                    if data.get("policy") == p.policy:
                        also = data.setdefault("also_for", [])
                        if p.title not in also:
                            also.append(p.title)
                            db.execute("UPDATE proposals SET data = ? WHERE id = ?", (json.dumps(data), row["id"]))
                        return int(row["id"])
            cur = db.execute(
                "INSERT INTO proposals (run_id, fingerprint, title, policy_kind, destructive, status, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, p.fingerprint, p.title, p.policy_kind, int(p.destructive), p.status, json.dumps(p.__dict__)))
            return int(cur.lastrowid)

    def proposals(self, status: str | None = None) -> list[dict]:
        if status:
            rows = self.db.execute("SELECT id, run_id, fingerprint, title, policy_kind, destructive, status, data, "
                                   "decided_by FROM proposals WHERE status = ? ORDER BY id", (status,))
        else:
            rows = self.db.execute("SELECT id, run_id, fingerprint, title, policy_kind, destructive, status, data, "
                                   "decided_by FROM proposals ORDER BY id")
        return [dict(r) for r in rows]

    def decide(self, proposal_id: int, approve: bool, who: str) -> None:
        status = "approved" if approve else "rejected"
        with self.tx() as db:
            row = db.execute("SELECT data FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
            if row is None:
                raise KeyError(f"no proposal {proposal_id}")
            data = json.loads(row["data"])
            data["status"] = status
            db.execute("UPDATE proposals SET status = ?, data = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                       (status, json.dumps(data), who, time.time(), proposal_id))
        self.log(None, "human", f"proposal-{status}", {"proposal_id": proposal_id, "by": who})

    def get_proposal(self, proposal_id: int) -> dict | None:
        row = self.db.execute("SELECT id, status, data FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None:
            return None
        return dict(json.loads(row["data"]), id=row["id"], status=row["status"])

    def set_proposal_status(self, proposal_id: int, status: str) -> None:
        with self.tx() as db:
            row = db.execute("SELECT data FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
            data = json.loads(row["data"])
            data["status"] = status
            db.execute("UPDATE proposals SET status = ?, data = ? WHERE id = ?", (status, json.dumps(data), proposal_id))

    # ---- audit trail ------------------------------------------------------
    def log(self, run_id: int | None, agent: str, action: str, detail: dict | str | None = None) -> None:
        with self.tx() as db:
            db.execute("INSERT INTO events (ts, run_id, agent, action, detail) VALUES (?, ?, ?, ?, ?)",
                       (time.time(), run_id, agent, action,
                        detail if isinstance(detail, str) else json.dumps(detail or {})))

    def events(self, run_id: int | None = None) -> list[dict]:
        if run_id is None:
            rows = self.db.execute("SELECT * FROM events ORDER BY id")
        else:
            rows = self.db.execute("SELECT * FROM events WHERE run_id = ? ORDER BY id", (run_id,))
        return [dict(r) for r in rows]
