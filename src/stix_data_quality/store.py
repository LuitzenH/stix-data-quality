"""Disk-backed SQLite store for all cross-object checks."""

import collections
import sqlite3

from .constants import WELL_KNOWN_MARKINGS


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------

SCHEMA = """
PRAGMA journal_mode=OFF;
PRAGMA synchronous=OFF;
PRAGMA cache_size=-262144;
CREATE TABLE objects (id TEXT, type TEXT, cat TEXT, version TEXT, digest TEXT,
    file INTEGER, pos INTEGER, created_by TEXT, n_markings INTEGER,
    has_desc INTEGER, has_labels INTEGER, revoked INTEGER, valid_until TEXT,
    pattern_type TEXT, name TEXT, confidence INTEGER, pattern_key TEXT,
    desc_key TEXT, desc_text TEXT, value_key TEXT, value_text TEXT, valid_from TEXT,
    author_ext TEXT, cmp_text TEXT, rel_type TEXT, loc_key TEXT, loc_name TEXT,
    missing_fields TEXT, tlp_version TEXT);
CREATE TABLE extsrc (id TEXT, version TEXT, source TEXT);
CREATE TABLE hashes (id TEXT, version TEXT, kind TEXT, alg TEXT, val TEXT, n INTEGER,
    is_multi INTEGER);
CREATE TABLE refs (src_id TEXT, src_version TEXT, path TEXT, target TEXT);
CREATE TABLE issues (severity TEXT, code TEXT, object_id TEXT, object_type TEXT,
    file INTEGER, pos INTEGER, path TEXT, message TEXT);
CREATE TABLE deferred (severity TEXT, code TEXT, object_id TEXT, object_type TEXT,
    file INTEGER, pos INTEGER, path TEXT, message TEXT, version TEXT);
CREATE TABLE names (id TEXT, version TEXT, type TEXT, norm TEXT, original TEXT);
CREATE TABLE labels (id TEXT, version TEXT, label TEXT);
CREATE TABLE external (id TEXT PRIMARY KEY, label TEXT);
"""


class Store:
    def __init__(self, db_path):
        self.db = sqlite3.connect(str(db_path))
        self.db.executescript(SCHEMA)
        self.db.executemany("INSERT INTO external VALUES (?, ?)", WELL_KNOWN_MARKINGS.items())
        self.stats = collections.Counter()
        self.pending = 0

    def add_issues(self, rows):
        if rows:
            self.db.executemany("INSERT INTO issues VALUES (?,?,?,?,?,?,?,?)", rows)

    def store(self, result):
        issues, objects, refs, stats, deferred, names, labels, hash_rows, ext_rows = result
        self.add_issues(issues)
        self.db.executemany("INSERT INTO objects VALUES (" + ",".join("?" * 29) + ")",
                            objects)
        self.db.executemany("INSERT INTO extsrc VALUES (?,?,?)", ext_rows)
        self.db.executemany("INSERT INTO hashes VALUES (?,?,?,?,?,?,?)", hash_rows)
        self.db.executemany("INSERT INTO refs VALUES (?,?,?,?)", refs)
        self.db.executemany("INSERT INTO deferred VALUES (?,?,?,?,?,?,?,?,?)", deferred)
        self.db.executemany("INSERT INTO names VALUES (?,?,?,?,?)", names)
        self.db.executemany("INSERT INTO labels VALUES (?,?,?)", labels)
        self.stats.update(stats)
        self.pending += 1
        if self.pending >= 50:
            self.db.commit()
            self.pending = 0

    def q(self, sql, args=()):
        return self.db.execute(sql, args).fetchall()

    def one(self, sql, args=()):
        row = self.db.execute(sql, args).fetchone()
        return row[0] if row and row[0] is not None else 0
