import hashlib, json, threading, uuid
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, request, jsonify, abort
import db

BASE_DIR = Path(__file__).resolve().parent
CERT_DIR = BASE_DIR / "certs"

app = Flask(__name__)
lock = threading.Lock()

METHOD = "project_ledger"
DOC_FIELDS = ("type", "tsa", "documentHash", "signatureDate")
HASHED = ("idx", "id", *DOC_FIELDS, "registeredAt", "prevHash")


def block_hash(row):
    data = {k: row[k] for k in HASHED}
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@app.get("/")
def index():
    return "Welcome to the DIDIT Ledger API"


@app.post("/dids")
def register():
    doc = request.get_json(silent=True)
    if not isinstance(doc, dict) or any(k not in doc for k in DOC_FIELDS):
        abort(400)

    method = doc.get("did_method", METHOD)
    ident = uuid.uuid4().hex
    with lock, db.get_con() as con:
        last = db.last_block(con)
        row = {
            "idx": last[0] + 1 if last else 0,
            "id": f"did:{method}:{ident}",
            **{k: doc[k] for k in DOC_FIELDS},
            "registeredAt": datetime.now(timezone.utc).isoformat(),
            "prevHash": last[1] if last else "0" * 64,
        }
        row["hash"] = block_hash(row)
        db.insert(con, row)

    return jsonify({"identifier": ident, "did": row["id"]}), 201


@app.get("/dids/<ident>")
def resolve(ident):
    row = db.get(f"did:{METHOD}:{ident}")
    if not row:
        abort(404)
    return jsonify(
        {
            "didDocument": {k: row[k] for k in ("id", *DOC_FIELDS)},
            "registeredAt": row["registeredAt"],
            "block": {
                "index": row["idx"],
                "prevHash": row["prevHash"],
                "hash": row["hash"],
            },
        }
    )


if __name__ == "__main__":
    db.init_db()
    app.run(
        host="::",
        port=8443,
        ssl_context=(CERT_DIR / "ledger.crt", CERT_DIR / "ledger.key"),
    )
