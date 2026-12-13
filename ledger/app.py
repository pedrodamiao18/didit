import sqlite3, json
from flask import Flask, request, jsonify, abort

from db import *

DB = "ledger.db"

def get_con():
    return sqlite3.connect(DB)

app = Flask(__name__)


@app.route('/')
def index():
    return  "Welcome to the DIDIT Ledger API"

#@app.post('/dids')
#def register():

@app.route('/dids/<id>', methods=['GET'])
def get_did(id):
    row = get(id)

    if not row:
        abort(404)
    idx, ts, doc, prev_hash, h = row
    return jsonify({"didDocument": json.loads(doc), "registeredAt": ts,
                    "block": {"index": idx, "prevHash": prev_hash, "hash": h}})

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8080)    