from flask import Flask, request, Response
from asn1crypto import tsp, core, cms, x509, pem
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from datetime import datetime, timezone
import requests
import secrets
from pathlib import Path
import os

tsp.TimeStampResp._fields = [
    ('status', tsp.PKIStatusInfo),
    ('time_stamp_token', cms.ContentInfo, {'optional': True}),
]

HASHES = {"sha256": hashes.SHA256, "sha512": hashes.SHA512}
LEDGER_URL = os.environ.get("LEDGER_URL", "https://localhost:8443/")
OID_POLICY = "1.3.6.1.4.1.32473.1"
OID_EXT = "1.3.6.1.4.1.32473.1.1"
LEDGER_CERT = os.environ.get(
    "LEDGER_CERT",
    Path(__file__).resolve().parents[1] / "ledger" / "certs" / "ledger.crt",
)
CERT_PATH = Path(__file__).resolve().parents[0] / "certs" / "tsa.crt"
KEY_PATH = Path(__file__).resolve().parents[0] / "certs" / "tsa.key"

with open(KEY_PATH, "rb") as f:
    PRIV = serialization.load_pem_private_key(f.read(), password=None)

with open(CERT_PATH, "rb") as f:
    _, _, cert_der = pem.unarmor(f.read())

CERT = x509.Certificate.load(cert_der)


app = Flask(__name__)


class error(Exception):
    def __init__(self, msg, code):
        super().__init__(msg)
        self.msg, self.code = msg, code


def parse_raw_request(raw):
    try:
        req = tsp.TimeStampReq.load(raw)
        # print(req.native)
        req.native
    except Exception:
        raise error("TimeStampReq inválido", 404)

    msg_imprint = req["message_imprint"]
    alg = msg_imprint["hash_algorithm"]["algorithm"].native
    digest = msg_imprint["hashed_message"].native

    if alg not in HASHES:
        raise error(f"algoritmo não suportado: {alg}", 404)

    if len(digest) != HASHES[alg]().digest_size:
        raise error("tamanho do digest incorreto", 404)

    if req["req_policy"].native is not None:
        if req["req_policy"].native != OID_POLICY:
            raise error("unacceptedPolicy", 404)
    # cert_req = req["cert_req"]

    did_method = "project_ledger"
    for ext in req["extensions"]:
        if ext["extn_id"].dotted == OID_EXT:
            did_method = core.UTF8String.load(ext["extn_value"].native).native

    return req, msg_imprint, alg, digest, did_method


def register_did(digest, date, did_method):

    payload = {
        # "id": "did:project_ledger:1",
        "type": "TSASignatureEvidenceDIDDocument",
        "tsa": CERT.subject.native["common_name"],
        "documentHash": digest,
        "signatureDate": date,
        "did_method": did_method,
    }

    try:
        r = requests.post(
            f"{LEDGER_URL.rstrip('/')}/dids",
            json=payload,
            verify=str(LEDGER_CERT),
            timeout=10,
        )

        r.raise_for_status()
        id = r.json()["did"]
    except Exception as e:
        raise error(f"ledger indisponível: {e}", 404)

    return id


def token(req, msg_imprint, date, did):

    params = {
        "version": "v1",
        "message_imprint": msg_imprint,
        "serial_number": secrets.randbits(160),
        "gen_time": date,
        # "extensions": req["extensions"],
    }

    if req["req_policy"].native is not None:
        if req["req_policy"].native != OID_POLICY:
            params["policy"] = req["req_policy"].native
    else:
        params["policy"] = OID_POLICY

    if req["nonce"].native is not None:
        params["nonce"] = req["nonce"].native

    exts = tsp.Extensions(
        [
            {
                "extn_id": OID_EXT,
                "critical": False,
                "extn_value": core.UTF8String(did).dump(),
            }
        ]
    )

    params["extensions"] = exts

    return tsp.TSTInfo(params)


def sign_token(token, alg):
    digest = hashes.Hash(HASHES.get(alg)())
    digest.update(token.dump())
    hash = digest.finalize()

    cert_digest = hashes.Hash(HASHES.get(alg)())
    cert_digest.update(CERT.dump())
    certf = cert_digest.finalize()

    def sig_atrb(type, value):
        return cms.CMSAttribute({"type": type, "values": value})

    sig_att = cms.CMSAttributes(
        [
            sig_atrb("content_type", [cms.ContentType("tst_info")]),
            sig_atrb("message_digest", [hash]),
            sig_atrb(
                "signing_certificate_v2",
                [
                    tsp.SigningCertificateV2(
                        {
                            "certs": [
                                tsp.ESSCertIDv2(
                                    {
                                        "hash_algorithm": tsp.DigestAlgorithm(
                                            {"algorithm": alg}
                                        ),
                                        "cert_hash": certf,
                                        "issuer_serial": tsp.IssuerSerial(
                                            {
                                                "issuer": [
                                                    x509.GeneralName(
                                                        name="directory_name",
                                                        value=CERT.issuer,
                                                    )
                                                ],
                                                "serial_number": CERT.serial_number,
                                            }
                                        ),
                                    }
                                )
                            ]
                        }
                    )
                ],
            ),
        ]
    )

    print(sig_att.native)
    ## byte 31 ASN.1 DER tag SET of instead of a0
    to_sign = b"\x31" + sig_att.dump()[1:]
    signature = PRIV.sign(to_sign, padding.PKCS1v15(), HASHES.get(alg)())

    sig_ident = cms.SignerIdentifier(
        {
            "issuer_and_serial_number": cms.IssuerAndSerialNumber(
                {
                    "issuer": CERT.issuer,
                    "serial_number": CERT.serial_number,
                }
            )
        }
    )
    sig_info = cms.SignerInfo(
        {
            "version": "v1",
            "sid": sig_ident,
            "digest_algorithm": {"algorithm": alg},
            "signed_attrs": sig_att,
            "signature_algorithm": cms.SignedDigestAlgorithm(
                {"algorithm": alg + "_rsa"}
            ),
            "signature": signature,
        }
    )
    sig = cms.SignedData(
        {
            "version": "v3",
            "digest_algorithms": [{"algorithm": alg}],
            "encap_content_info": {
                "content_type": "tst_info",
                "content": token,
            },
            "certificates": [cms.CertificateChoices({"certificate": CERT})],
            "signer_infos": [sig_info],
        }
    )
    return sig


@app.post("/sign")
def tsa():
    try:
        # print(request.get_data().native)
        req, msg_imprint, alg, digest, did_method = parse_raw_request(
            request.get_data()
        )

        date = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S.%fZ")
        # print(date)
        print(alg)
        did = register_did(digest=digest.hex(), date=date, did_method=did_method)
        # print(did)
        token1 = token(req=req, msg_imprint=msg_imprint, date=date, did=did)
        # print(tsp.TSTInfo.load(token1.dump()).native)

        # print(CERT.issuer)
        sig = sign_token(token=token1, alg=alg)

    except error as e:

        err = tsp.TimeStampResp(
            {
                "status": {
                    "status": "rejection",
                    "status_string": e.msg,
                    "fail_info": {"tsa token generation failed"},
                },
            }
        )
        return Response(
            err.dump(),
            content_type="application/timestamp-reply",
            status=200,
        )

    res = tsp.TimeStampResp(
        {
            "status": {"status": "granted"},
            "time_stamp_token": cms.ContentInfo(
                {
                    "content_type": "signed_data",
                    "content": sig,
                }
            ),
        }
    )
    return Response(
        res.dump(),
        content_type="application/timestamp-reply",
        status=200,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
