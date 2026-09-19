"""Atomic reconstruction checkpoints, independent of the findings database."""

import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Optional


STORE_VERSION = 2


def fingerprint(value) -> str:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def file_hash(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class ReconstructionStore:
    def __init__(self, root: str):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.root / "state.sqlite3", timeout=30)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS artifacts "
            "(stage TEXT, key TEXT, digest TEXT NOT NULL, "
            "PRIMARY KEY(stage, key))"
        )
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS jobs "
            "(key TEXT PRIMARY KEY, rounds INTEGER NOT NULL, status TEXT NOT NULL)"
        )
        # Additive migration: originals, accepted candidates, and round counts
        # survive evidence-index changes.
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS evidence_nodes "
            "(scope TEXT, identity TEXT, kind TEXT NOT NULL, payload TEXT NOT NULL, "
            "PRIMARY KEY(scope, identity))"
        )
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS evidence_links "
            "(scope TEXT, source TEXT, target TEXT, kind TEXT, "
            "PRIMARY KEY(scope, source, target, kind))"
        )
        self.connection.execute(
            "CREATE INDEX IF NOT EXISTS evidence_incoming ON evidence_links(scope, target)"
        )
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS evidence_names "
            "(scope TEXT, name TEXT, identity TEXT, PRIMARY KEY(scope, name, identity))"
        )
        self.connection.commit()

    @contextmanager
    def lock(self, identity: str):
        # Project commands run in WSL. flock releases automatically on crash.
        import fcntl

        directory = self.root / "locks"
        directory.mkdir(exist_ok=True)
        with (directory / (identity + ".lock")).open("a") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("This reconstruction is already running") from exc
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)

    def get(self, stage: str, key: str):
        row = self.connection.execute(
            "SELECT digest FROM artifacts WHERE stage=? AND key=?", (stage, key)
        ).fetchone()
        if not row:
            return None
        digest = row[0]
        try:
            value = json.loads(
                (self.root / "objects" / (digest + ".json")).read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            value = None
        if value is None or fingerprint(value) != digest:
            with self.connection:
                self.connection.execute(
                    "DELETE FROM artifacts WHERE stage=? AND key=?", (stage, key)
                )
            return None
        return value

    def put(self, stage: str, key: str, value):
        digest = fingerprint(value)
        path = self.root / "objects" / (digest + ".json")
        # Replace even an existing object: a corrupt file must be repairable.
        atomic_json(path, value)
        with self.connection:
            self.connection.execute(
                "INSERT OR REPLACE INTO artifacts VALUES (?, ?, ?)",
                (stage, key, digest),
            )

    def claim_round(self, key: str, limit: int = 2) -> bool:
        with self.connection:
            row = self.connection.execute(
                "SELECT rounds FROM jobs WHERE key=?", (key,)
            ).fetchone()
            rounds = row[0] if row else 0
            if rounds >= limit:
                return False
            self.connection.execute(
                "INSERT OR REPLACE INTO jobs VALUES (?, ?, 'running')",
                (key, rounds + 1),
            )
        return True

    def delete(self, stage: str, key: str):
        with self.connection:
            self.connection.execute(
                "DELETE FROM artifacts WHERE stage=? AND key=?", (stage, key)
            )

    def finish_job(self, key: str, status: str):
        if status not in ("accepted", "rejected", "unavailable"):
            raise ValueError("Invalid repair status")
        with self.connection:
            self.connection.execute(
                "UPDATE jobs SET status=? WHERE key=?", (status, key)
            )

    def release_round(self, key: str):
        """No candidate was produced; retain the round for a later healthy run."""
        with self.connection:
            self.connection.execute(
                "UPDATE jobs SET rounds=MAX(0, rounds-1), status='pending' WHERE key=?",
                (key,),
            )

    def close(self):
        self.connection.close()

    def index_evidence(self, scope: str, nodes, links, names=()):
        with self.connection:
            self.connection.execute(
                "DELETE FROM evidence_links WHERE scope=?", (scope,)
            )
            self.connection.execute(
                "DELETE FROM evidence_nodes WHERE scope=?", (scope,)
            )
            self.connection.execute(
                "DELETE FROM evidence_names WHERE scope=?", (scope,)
            )
            self.connection.executemany(
                "INSERT INTO evidence_nodes VALUES (?, ?, ?, ?)",
                [
                    (scope, identity, kind, json.dumps(payload, ensure_ascii=False))
                    for identity, kind, payload in nodes
                ],
            )
            self.connection.executemany(
                "INSERT OR IGNORE INTO evidence_links VALUES (?, ?, ?, ?)",
                [(scope, source, target, kind) for source, target, kind in links],
            )
            self.connection.executemany(
                "INSERT OR IGNORE INTO evidence_names VALUES (?, ?, ?)",
                [(scope, name, identity) for name, identity in names],
            )

    def context_records(self, scope: str, source: str, diagnostic_names=()):
        tokens = sorted(set(diagnostic_names))[:200]
        named = (
            " OR n.identity IN (SELECT identity FROM evidence_names WHERE scope=? AND name IN ("
            + ",".join("?" for _ in tokens)
            + "))"
            if tokens
            else ""
        )
        rows = self.connection.execute(
            "SELECT n.kind, n.payload FROM evidence_nodes n WHERE n.scope=? AND (n.identity IN "
            "(SELECT target FROM evidence_links WHERE scope=? AND source=?)"
            + named
            + ") ORDER BY n.kind, n.identity",
            (scope, scope, source, scope, *tokens)
            if tokens
            else (scope, scope, source),
        )
        return [{"kind": kind, **json.loads(payload)} for kind, payload in rows]


def output_inventory(root: str) -> Dict[str, str]:
    """Track reconstruction files, leaving root packaging artifacts untouched."""
    directory = Path(root)
    paths = sorted(directory.rglob("*"))
    if any(path.is_symlink() for path in paths):
        raise ValueError("Output contains a symlink; refusing to write through it")
    return {
        str(path.relative_to(directory)): file_hash(str(path))
        for path in paths
        if path.is_file()
        and ".git" not in path.relative_to(directory).parts
        and not (path.parent == directory and path.name in ("README.md", ".gitignore"))
    }


def verify_output(
    root: str,
    inventory: Optional[Dict[str, str]],
    previous: Optional[Dict[str, str]] = None,
):
    current = output_inventory(root)
    if previous is not None and inventory is not None:
        # A killed publisher can leave a mixture of old and new atomic files.
        # Only the two recorded hashes are owned; manual edits still fail.
        valid = all(name in inventory or name in previous for name in current)
        valid = valid and all(
            value in (inventory.get(name), previous.get(name))
            for name, value in current.items()
        )
        valid = valid and all(
            name in current for name in inventory.keys() & previous.keys()
        )
    else:
        valid = inventory is not None and current == inventory
    if not valid:
        raise ValueError(
            "Output changed or is not owned by this run; use --force to replace it"
        )


def publish_output(
    store: ReconstructionStore, key: str, binary_hash: str, draft: str, destination: str
):
    """Journal a complete export, then replace individual files atomically."""
    source, target = Path(draft), Path(destination)
    inventory, previous = output_inventory(draft), output_inventory(destination)
    checkpoint = {"binary_hash": binary_hash, "inventory": inventory}
    store.put("output", key, {**checkpoint, "previous_inventory": previous})
    for name in inventory:
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        # Keep staging files outside the exported tree, on its filesystem.
        # A hard kill cannot leave a partial file that looks like a manual edit.
        descriptor, temporary = tempfile.mkstemp(
            prefix=".clawmark-publishing-", dir=target.parent
        )
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write((source / name).read_bytes())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    for name in previous.keys() - inventory.keys():
        (target / name).unlink()
    store.put("output", key, checkpoint)
