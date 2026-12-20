# Test cases for `semgrep --test .semgrep/` (rules in custom-rules.yml).
import hashlib


def query(db, item_id, name):
    # ruleid: python-sql-built-with-fstring
    db.execute(f"SELECT * FROM items WHERE id = {item_id}")
    # ruleid: python-sql-built-with-fstring
    db.execute("SELECT * FROM items WHERE name = '" + name + "'")
    # ok: python-sql-built-with-fstring
    db.execute("SELECT * FROM items WHERE id = ?", (item_id,))


def digest(data):
    # ruleid: weak-crypto-md5
    return hashlib.md5(data)
