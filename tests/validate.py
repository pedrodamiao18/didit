#!/usr/bin/env python3
"""
    python tests/validate.py
    ou
    python tests/validate.py src/input.txt src/signature.sig src/pk.key src/token.der src/certs/tsa.crt ledger/certs/ledger.crt
"""


import sys, os, json, hashlib, requests
from datetime import datetime, timezone, timedelta
from asn1crypto import tsp, x509, pem, core
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

DEFAULT_DOCUMENT = "src/input.txt"
DEFAULT_SIGNATURE = "src/signature.sig"
DEFAULT_PUBLIC_KEY = "src/public_key.pem"
DEFAULT_TOKEN = "src/token.der"
DEFAULT_TSA_CERT = "src/certs/tsa.crt"
DEFAULT_LEDGER_CERT = "ledger/certs/ledger.crt"

OID_EXT = "1.3.6.1.4.1.32473.1.1"
LEDGER_URL = os.environ.get("LEDGER_URL", "https://localhost:8443")
TOLERANCE = timedelta(seconds=60) 
H = {"sha256": hashes.SHA256, "sha512": hashes.SHA512}
ok_all = True



def check(name, cond, fatal=True):
    global ok_all
    print(f"[{'OK' if cond else ('FAIL' if fatal else 'WARN')}] {name}")
    if not cond and fatal:
        ok_all = False
    return bool(cond)


def finish():
    print("\nVERIFICATION:", "OK" if ok_all else "FAILED")
    sys.exit(0 if ok_all else 1)


def parse_date(s):
    for fmt in ("%Y%m%d%H%M%S.%fZ", "%Y%m%d%H%M%SZ"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise ValueError(s)


file = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_DOCUMENT
sigf = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_SIGNATURE
pkf = sys.argv[3] if len(sys.argv) > 3 else DEFAULT_PUBLIC_KEY
tokf = sys.argv[4] if len(sys.argv) > 4 else DEFAULT_TOKEN

tsa_crt = sys.argv[5] if len(sys.argv) > 5 else DEFAULT_TSA_CERT
ledger_crt = sys.argv[6] if len(sys.argv) > 6 else DEFAULT_LEDGER_CERT


def readfile(file):
    with open(file, "rb") as f:
        return f.read()

data, sig = readfile(file), readfile(sigf)


# 1. original digital signature
try:
    serialization.load_pem_public_key(readfile(pkf)).verify(
        sig, data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256())
    check("1. original digital signature", True)
except Exception:
    check("1. original digital signature", False)



resp = tsp.TimeStampResp.load(readfile(tokf))
if not check("Timestamp response was granted", resp["status"]["status"].native == "granted"):
    finish()

signdata = resp["time_stamp_token"]["content"]
tst = signdata["encap_content_info"]["content"].parsed
mi = tst["message_imprint"]
alg = mi["hash_algorithm"]["algorithm"].native


# 2. Recompute the digest of the timestamped object 
try:
    calculatedhash = hashlib.new(alg, sig).digest()
    check("2. Digest recomputed", True)
except (ValueError, TypeError):
    check("2. Digest recomputed", False)
    finish()


# 3. Verify that the recomputed digest matches the message imprint
tokenhash = mi["hashed_message"].native
check("3. Digest matches the token message imprint", calculatedhash == tokenhash)


# 4. TSA signature verification
cert = signdata["certificates"][0].chosen
si = signdata["signer_infos"][0]
try:
    sa = si["signed_attrs"]
    attrs = {a["type"].native: a["values"][0] for a in sa}
    assert attrs["message_digest"].native == hashlib.new(alg, tst.dump()).digest()

    serialization.load_der_public_key(cert.public_key.dump()).verify(
        si["signature"].native, b"\x31" + sa.dump()[1:], padding.PKCS1v15(), H[alg]())
    
    if tsa_crt:
        assert cert.dump() == x509.Certificate.load(pem.unarmor(readfile(tsa_crt))[2]).dump()
    
    check("4. TSA signature verification", True, fatal=False)
except Exception as e:
    check(f"4. TSA signature verification ({e})", False, fatal=False)


# 5.  Extract and verify the DID from the token
did = None
for e in tst["extensions"] or []:
    if e["extn_id"].dotted == OID_EXT:
        did = core.UTF8String.load(e["extn_value"].native).native

if not check("5. DID found in token extension", did and did.startswith("did:project_ledger:")):
    finish()


# 6.  Fetch the DID document
try:
    res = requests.get(f"{LEDGER_URL.rstrip('/')}/dids/{did.rsplit(':', 1)[1]}", verify=ledger_crt, timeout=10)

except requests.RequestException as e:
    check(f"6. Ledger accessible ({e.__class__.__name__})", False)
    finish()
if not check("6. DID successfully resolved in the Ledger", res.status_code == 200):
    finish()

j = res.json()
didd = j["didDocument"]
blk = j["block"]


# 7. Check the evidence object 
gentime = tst["gen_time"].native
evidencedate = parse_date(didd["signatureDate"])
regdate = datetime.fromisoformat(j["registeredAt"])
check("7a. TSA matches the token certificate", didd["tsa"] == cert.subject.native["common_name"])
check("7b. Signature timestamp matches the evidence", evidencedate == gentime)
check(f"7c. Generation time: gen_time <= ledger registration <= gen_time+{TOLERANCE.seconds}s", gentime <= regdate <= gentime + TOLERANCE)
check("7d. Message imprint matches the evidence", didd["documentHash"] == mi["hashed_message"].native.hex())
check("7e. Evidence id matches the DID in the token", didd["id"] == did)


# 8. Verify the ledger correctness
row = {
    "idx": blk["index"],
    "id": didd["id"],
    **{k: didd[k] for k in ("type", "tsa", "documentHash", "signatureDate")},
    "registeredAt": j["registeredAt"], 
    "prevHash": blk["prevHash"]
}
h = hashlib.sha256(json.dumps(row, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
check("8. Ledger block hash is consistent", h == blk["hash"])
finish()
