"""Knowledge base: SQLite store for findings history, runs, proposals and the audit trail.

One file, no server. Every agent decision is written to ``events`` so the
platform keeps a full, queryable audit trail of what it did and why.
"""
from __future__ import annotations

import errno
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator

from aisec.core.models import Assessment, Finding, Proposal, Severity
from aisec.core.targets import BadTarget

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL,
    sources TEXT,
    summary TEXT,
    origins TEXT                         -- the inputs read by the run, with or without findings (JSON list)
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
    run_id INTEGER, fingerprint TEXT,
    origin TEXT,                         -- the input the finding came from in that run
    PRIMARY KEY (run_id, fingerprint)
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


APPLIED = ("applied-verified", "applied-unverified")       # the states of a proposal whose fix is in place
WITHDRAWN = "withdrawn"         # it waited for a decision, and nothing asks for it any more


@contextmanager
def _refusals(path: str) -> Iterator[None]:
    """A file or a folder that this account may not write is a PermissionError here too, with its name: SQLite says
    "attempt to write a readonly database", and `aisec run` ended in a traceback after a first run with sudo."""
    try:
        yield
    except sqlite3.DatabaseError as exc:
        file = Path(path)
        if exc.sqlite_errorcode & 0xFF == sqlite3.SQLITE_NOTADB:
            raise BadTarget(f"{path} is not a knowledge base of aisec") from None
        if file.is_dir():
            raise BadTarget(f"{path} is a folder, and the knowledge base is a file") from None
        asked = file if file.exists() else file.parent
        if exc.sqlite_errorcode & 0xFF not in (sqlite3.SQLITE_READONLY, sqlite3.SQLITE_CANTOPEN):
            raise
        if not os.access(asked, os.R_OK | os.W_OK):
            raise PermissionError(errno.EACCES, str(exc), str(file)) from exc
        if not os.access(file.parent, os.W_OK):              # SQLite writes its journal beside the file
            raise PermissionError(errno.EACCES, str(exc), str(file.parent)) from exc
        raise


class KnowledgeBase:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with _refusals(self.path):
            self.db = sqlite3.connect(self.path, timeout=30)     # another aisec may be writing: a cycle, the dashboard
            self.db.row_factory = sqlite3.Row
            self.db.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        """Columns added since a knowledge base was created (CREATE TABLE IF NOT EXISTS leaves an older table as it
        is). The rows already there keep NULL in them, which is read as "recorded before"."""
        # each statement is written out: no SQL is built from a string here, not even from these two names
        if "origins" not in {row["name"] for row in self.db.execute("PRAGMA table_info(runs)")}:
            with self.tx() as db:
                db.execute("ALTER TABLE runs ADD COLUMN origins TEXT")
        if "origin" not in {row["name"] for row in self.db.execute("PRAGMA table_info(run_findings)")}:
            with self.tx() as db:
                db.execute("ALTER TABLE run_findings ADD COLUMN origin TEXT")

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with _refusals(self.path), self.db:
            yield self.db

    # ---- runs -------------------------------------------------------------
    def start_run(self, sources: Iterable[str], origins: Iterable[str] | None = None) -> int:
        """``origins``: the inputs the run read, with or without findings (see ``aisec.core.drift``). None for a
        run that does not say them."""
        with self.tx() as db:
            cur = db.execute("INSERT INTO runs (started_at, sources, origins) VALUES (?, ?, ?)",
                             (time.time(), json.dumps(sorted(set(sources))),
                              None if origins is None else json.dumps(sorted(set(origins)))))
            return int(cur.lastrowid)

    def set_run_sources(self, run_id: int, sources: Iterable[str]) -> None:
        """The tools a run covers, once known: the ones of its findings and the ones of the inputs it read."""
        with self.tx() as db:
            db.execute("UPDATE runs SET sources = ? WHERE id = ?", (json.dumps(sorted(set(sources))), run_id))

    def run_origins(self, run_id: int) -> set[str] | None:
        """The inputs a run read; None for a run recorded before they were kept."""
        row = self.db.execute("SELECT origins FROM runs WHERE id = ?", (run_id,)).fetchone()
        return None if row is None or row["origins"] is None else set(json.loads(row["origins"]))

    def previous_run_of_origin(self, run_id: int, origin: str) -> int | None:
        """The last finished run before ``run_id`` that read this input."""
        rows = self.db.execute("SELECT id, origins FROM runs WHERE id < ? AND finished_at IS NOT NULL "
                               "AND origins IS NOT NULL ORDER BY id DESC", (run_id,)).fetchall()
        return next((int(row["id"]) for row in rows if origin in json.loads(row["origins"])), None)

    def tools_of(self, fingerprints: Iterable[str]) -> set[str]:
        """The tools of these findings (the part of their source before a colon)."""
        wanted = set(fingerprints)
        if not wanted:
            return set()
        rows = self.db.execute("SELECT fingerprint, source FROM findings")      # filtered here: no list in the SQL
        return {str(row["source"] or "").split(":")[0] for row in rows if row["fingerprint"] in wanted}

    def origin_fingerprints(self, run_id: int, origin: str | None) -> set[str]:
        """The findings a run got from one input; ``None``: the ones recorded without an input."""
        if origin is None:
            rows = self.db.execute("SELECT fingerprint FROM run_findings WHERE run_id = ? AND origin IS NULL", (run_id,))
        else:
            rows = self.db.execute("SELECT fingerprint FROM run_findings WHERE run_id = ? AND origin = ?", (run_id, origin))
        return {row["fingerprint"] for row in rows}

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
    def record_findings(self, run_id: int, findings: list[Finding], origins: dict[str, str] | None = None) -> None:
        """``origins``: fingerprint -> the input the finding came from in this run."""
        origins = origins or {}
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
                db.execute("INSERT OR IGNORE INTO run_findings (run_id, fingerprint, origin) VALUES (?, ?, ?)",
                           (run_id, fp, origins.get(fp)))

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

    @classmethod
    def read_only(cls, path: str | Path) -> "KnowledgeBase":
        """An existing knowledge base, opened to be read and nothing else (the dashboard): the file is not created,
        no table is added to it, and SQLite itself refuses a write. FileNotFoundError when it is not there."""
        file = Path(path)
        if not file.is_file():
            raise FileNotFoundError(f"no knowledge base at {path}: run `aisec run` first")
        kb = cls.__new__(cls)
        kb.path = str(file)
        kb.db = sqlite3.connect(file.resolve().as_uri() + "?mode=ro", uri=True)
        kb.db.row_factory = sqlite3.Row
        with _refusals(kb.path):
            tables = {row["name"] for row in kb.db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "runs" not in tables:            # an empty file, a database of something else
            kb.db.close()
            raise BadTarget(f"{path} is not a knowledge base of aisec")
        return kb

    def last_run(self) -> dict | None:
        """The last run that finished: its number, when, its sources and its summary."""
        row = self.db.execute("SELECT id, started_at, finished_at, sources, summary FROM runs "
                              "WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return None
        return {"id": row["id"], "started_at": row["started_at"], "finished_at": row["finished_at"],
                "sources": json.loads(row["sources"] or "[]"), "summary": json.loads(row["summary"] or "{}")}

    def open_overview(self) -> list[dict]:
        """The open findings with what triage said of each, the most urgent first (the dashboard's list)."""
        rows = self.db.execute(
            "SELECT fingerprint, source, rule_id, title, severity, resource, location, status, score, priority, reasons, "
            "first_seen_run, last_seen_run FROM findings WHERE status = 'open' "
            "ORDER BY COALESCE(priority, 'P9'), COALESCE(score, 0) DESC, severity DESC, title")
        return [dict(r) for r in rows]

    def proposals_of(self, fingerprint: str) -> list[dict]:
        rows = self.db.execute("SELECT id, title, policy_kind, destructive, status, decided_by FROM proposals "
                               "WHERE fingerprint = ? ORDER BY id", (fingerprint,))
        return [dict(r) for r in rows]

    def get_finding(self, fingerprint: str) -> Finding | None:
        row = self.db.execute("SELECT data FROM findings WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return Finding.from_dict(json.loads(row["data"])) if row else None

    def open_findings(self, min_severity: Severity = Severity.INFO, statuses: tuple[str, ...] = ("open",)) -> list[Finding]:
        marks = ",".join("?" * len(statuses))
        rows = self.db.execute(f"SELECT data FROM findings WHERE status IN ({marks}) AND severity >= ? "
                               "ORDER BY severity DESC", (*statuses, int(min_severity))).fetchall()
        return [Finding.from_dict(json.loads(r["data"])) for r in rows]

    def open_not_read(self, run_id: int) -> list[dict]:
        """The findings that are still open and that run ``run_id`` did not read, most severe first: each as its
        dict, with the priority it was last given, ``last_run`` (the run that last read it) and ``origin`` (its
        input in that run, "" when it had none). Since #370 a finding of an input that is not read again stays
        open; a report or an export that lists only what the run read leaves it out (#386)."""
        rows = self.db.execute(
            "SELECT f.data, f.score, f.priority, f.last_seen_run, "
            "(SELECT origin FROM run_findings WHERE fingerprint = f.fingerprint AND run_id = f.last_seen_run) AS origin "
            "FROM findings f WHERE f.status = 'open' "
            "AND f.fingerprint NOT IN (SELECT fingerprint FROM run_findings WHERE run_id = ?) "
            "ORDER BY f.severity DESC, f.fingerprint", (run_id,)).fetchall()
        return [dict(Finding.from_dict(json.loads(r["data"])).to_dict(), score=r["score"], priority=r["priority"],
                     last_run=r["last_seen_run"], origin=r["origin"] or "") for r in rows]

    def set_status(self, fingerprint: str, status: str) -> int:
        """Returns the number of findings changed: 0 when no finding has that fingerprint."""
        with self.tx() as db:
            return db.execute("UPDATE findings SET status = ? WHERE fingerprint = ?", (status, fingerprint)).rowcount

    def accepted_risks(self) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT fingerprint FROM findings WHERE status = 'accepted-risk'")}

    # ---- proposals / approvals -------------------------------------------
    def save_proposal(self, run_id: int, p: Proposal) -> int:
        with self.tx() as db:
            existing = db.execute("SELECT id, status, data FROM proposals WHERE fingerprint = ? AND title = ?",
                                  (p.fingerprint, p.title)).fetchone()
            if existing:
                # keep human decisions; refresh the content otherwise
                if existing["status"] in ("approved", "rejected"):
                    p.status = existing["status"]
                data, old = dict(p.__dict__), json.loads(existing["data"])
                if p.policy and old.get("policy") == p.policy:      # it is still the fix of the others it was for
                    data.update({key: old[key] for key in ("also_for", "also") if key in old})
                db.execute("UPDATE proposals SET run_id = ?, data = ?, status = ? WHERE id = ?",
                           (run_id, json.dumps(data), p.status, existing["id"]))
                return int(existing["id"])
            if p.policy:  # the same fix for several findings (e.g. one step shared by two attack paths): one proposal
                for row in db.execute("SELECT id, data FROM proposals WHERE policy_kind = ? AND fingerprint != ? "
                                      "AND status = 'pending-approval'", (p.policy_kind, p.fingerprint)).fetchall():
                    data = json.loads(row["data"])
                    if data.get("policy") == p.policy:
                        titles, also = data.setdefault("also_for", []), data.setdefault("also", {})
                        if p.title not in titles or also.get(p.fingerprint) != p.title:
                            titles += [] if p.title in titles else [p.title]
                            also[p.fingerprint] = p.title
                            db.execute("UPDATE proposals SET data = ? WHERE id = ?", (json.dumps(data), row["id"]))
                        return int(row["id"])
            cur = db.execute(
                "INSERT INTO proposals (run_id, fingerprint, title, policy_kind, destructive, status, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, p.fingerprint, p.title, p.policy_kind, int(p.destructive), p.status, json.dumps(p.__dict__)))
            return int(cur.lastrowid)

    def withdraw_proposals(self, run_id: int, proposed: dict[int, set[str]]) -> list[dict]:
        """Withdraw the fixes that wait for a decision and that nothing asks for any more: the problem is solved, its
        risk was accepted, or its fix is now another one. ``proposed``: the proposals this run made, each with the
        fingerprints of the findings it made them for. A finding that is still open and that the run did not read keeps
        its fix waiting, and so does a finding an older version did not name. What a person decided is left as it is.
        Returns what was withdrawn."""
        unread = {r[0] for r in self.db.execute(
            "SELECT fingerprint FROM findings WHERE status = 'open' "
            "AND fingerprint NOT IN (SELECT fingerprint FROM run_findings WHERE run_id = ?)", (run_id,))}
        gone = []
        with self.tx() as db:
            for row in db.execute("SELECT id, fingerprint, title, data FROM proposals "
                                  "WHERE status = 'pending-approval'").fetchall():
                data, wanted = json.loads(row["data"]), proposed.get(row["id"], set()) | unread
                also = data.get("also") or {}
                titles = data.get("also_for") or []
                unnamed = [t for t in titles if t not in also.values()] if unread else []
                still = {fp: title for fp, title in also.items() if fp in wanted}
                if row["fingerprint"] in wanted or still or unnamed:
                    left = [t for t in titles if t in still.values() or t in unnamed]
                    if left != titles or still != also:
                        data.update(also=still, also_for=left)
                        db.execute("UPDATE proposals SET data = ? WHERE id = ?", (json.dumps(data), row["id"]))
                    continue
                data["status"] = WITHDRAWN
                db.execute("UPDATE proposals SET status = ?, data = ? WHERE id = ?",
                           (WITHDRAWN, json.dumps(data), row["id"]))
                gone.append({"proposal_id": row["id"], "title": row["title"]})
        return gone

    def proposal_statuses(self) -> dict[tuple[str, str], str]:
        """(fingerprint, title) -> status of every proposal. One that shares the fix of another has no row of its own,
        only its title in ``also_for``: it is under ("", title)."""
        out = {}
        for row in self.db.execute("SELECT data, status FROM proposals WHERE data LIKE '%\"also_for\"%'"):
            out.update({("", title): row["status"] for title in json.loads(row["data"]).get("also_for") or []})
        for row in self.db.execute("SELECT fingerprint, title, status FROM proposals"):
            out[row["fingerprint"], row["title"]] = row["status"]
        return out

    def proposals(self, status: str | None = None) -> list[dict]:
        if status:
            rows = self.db.execute("SELECT id, run_id, fingerprint, title, policy_kind, destructive, status, data, "
                                   "decided_by FROM proposals WHERE status = ? ORDER BY id", (status,))
        else:
            rows = self.db.execute("SELECT id, run_id, fingerprint, title, policy_kind, destructive, status, data, "
                                   "decided_by FROM proposals ORDER BY id")
        return [dict(r) for r in rows]

    def decide(self, proposal_id: int, approve: bool, who: str, via: str | None = None) -> None:
        """A person approves or refuses a proposal. ``KeyError`` when there is no such proposal; ``ValueError`` when
        it was already applied: its state says what was done, and a refusal would not undo it (#425); or when it was
        withdrawn: nothing asks for it any more. ``via`` names where the decision was taken when it is not the command
        line; the audit trail keeps it."""
        status = "approved" if approve else "rejected"
        with self.tx() as db:
            row = db.execute("SELECT status, data FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
            if row is None:
                raise KeyError(f"no proposal {proposal_id}")
            if row["status"] in APPLIED:
                raise ValueError(f"proposal {proposal_id} is {row['status']}: it was applied, and a decision would not "
                                 "undo it")
            if row["status"] == WITHDRAWN:
                raise ValueError(f"proposal {proposal_id} was withdrawn: the problem it was for is solved or accepted, "
                                 "or its fix is now another one")
            data = json.loads(row["data"])
            data["status"] = status
            db.execute("UPDATE proposals SET status = ?, data = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                       (status, json.dumps(data), who, time.time(), proposal_id))
        self.log(None, "human", f"proposal-{status}",
                 {"proposal_id": proposal_id, "by": who} | ({"via": via} if via else {}))

    def get_proposal(self, proposal_id: int) -> dict | None:
        row = self.db.execute("SELECT id, status, data, decided_by FROM proposals WHERE id = ?",
                              (proposal_id,)).fetchone()
        if row is None:
            return None
        return dict(json.loads(row["data"]), id=row["id"], status=row["status"], decided_by=row["decided_by"])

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
