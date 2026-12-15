import sqlite3
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
DB = DATA_DIR / "ledger.db"

def get_con():
    return sqlite3.connect(DB)

def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with get_con() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS dids (
                idx            INTEGER PRIMARY KEY,
                id             TEXT UNIQUE NOT NULL,
                type           TEXT NOT NULL,
                tsa            TEXT NOT NULL,
                documentHash   TEXT NOT NULL,
                signatureDate  TEXT NOT NULL,
                registeredAt   TEXT NOT NULL,
                prevHash       TEXT NOT NULL,
                hash           TEXT NOT NULL
            )""")

def last_block(con):
    return con.execute(
        "SELECT idx, hash FROM dids ORDER BY idx DESC LIMIT 1").fetchone()

def insert(con, row):
    con.execute("""
        INSERT INTO dids (idx, id, type, tsa, documentHash, signatureDate,
                          registeredAt, prevHash, hash)
        VALUES (:idx, :id, :type, :tsa, :documentHash, :signatureDate,
                :registeredAt, :prevHash, :hash)""", row)

def get(did):
    with get_con() as con:
        con.row_factory = sqlite3.Row
        r = con.execute("SELECT * FROM dids WHERE id = ?", (did,)).fetchone()
        return dict(r) if r else None