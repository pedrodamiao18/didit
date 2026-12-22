from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import requests
from asn1crypto import tsp, core
import secrets
import os
from pathlib import Path

HASHES = {"sha256": hashes.SHA256, "sha512": hashes.SHA512}
TSA_URL = os.environ.get("TSA_URL", "http://localhost:8000/sign")
PATH = Path(__file__).resolve().parents[0]
OID_EXT = "1.3.6.1.4.1.32473.1.1"
METHOD = "project_ledger"


def read_file(file):
    with open(file, "rb") as f:
        data = f.read()

    return data


def store(pk, sig):

    public_key_bytes = pk.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(f"{PATH}/public_key.pem", "wb") as f:
        f.write(public_key_bytes)
    with open(f"{PATH}/signature.sig", "wb") as f:
        f.write(sig)


def sign(file, key_size, alg="sha256"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)

    public_key = private_key.public_key()

    sig = private_key.sign(
        read_file(file),
        padding.PSS(
            mgf=padding.MGF1(HASHES.get(alg)()), salt_length=padding.PSS.MAX_LENGTH
        ),
        HASHES.get(alg)(),
    )

    return store(public_key, sig)


def verify(file, signature, public_key, alg="sha256"):
    public_key.verify(
        signature,
        read_file(file),
        padding.PSS(
            mgf=padding.MGF1(HASHES.get(alg)()), salt_length=padding.PSS.MAX_LENGTH
        ),
        HASHES.get(alg)(),
    )

    return


def request(sig=f"{PATH}/signature.sig", alg="sha256"):
    with open(sig, "rb") as f:
        data = f.read()

    nonce = secrets.randbits(64)

    digest = hashes.Hash(HASHES.get(alg)())
    digest.update(data)
    hash_sig = digest.finalize()
    req = tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": alg},
                "hashed_message": hash_sig,
            },
            "nonce": nonce,
            "cert_req": True,
            "extensions": tsp.Extensions(
                [
                    {
                        "extn_id": OID_EXT,
                        "critical": False,
                        "extn_value": core.UTF8String(METHOD).dump(),
                    }
                ]
            ),
        }
    )

    return req.dump(), hash_sig, nonce


def send_requst():
    payload, hash_sig, nonce = request(sig=f"{PATH}/signature.sig", alg="sha256")

    r = requests.post(
        url=TSA_URL,
        data=payload,
        headers={"Content-Type": "application/timestamp-query"},
        timeout=10,
    )
    r.raise_for_status()

    resp = tsp.TimeStampResp.load(r.content)
    if resp["status"]["status"].native != "granted":
        raise RuntimeError("TSA rejected: ", resp["status"].native)

    tst = resp["time_stamp_token"]["content"]["encap_content_info"]["content"].parsed
    assert (
        tst["message_imprint"]["hashed_message"].native == hash_sig
    ), "message_imprint diffrent"
    assert tst["nonce"].native == nonce, "nonce diffrent"

    did = None
    for ext in tst["extensions"] or []:
        if ext["extn_id"].dotted == OID_EXT:
            did = core.UTF8String.load(ext["extn_value"].native).native
    if did is None or did.split(":")[1] != METHOD:
        raise RuntimeError("wrong didi")

    with open(f"{PATH}/token.der", "wb") as f:
        f.write(r.content)

    return did


if __name__ == "__main__":
    sign(file=f"{PATH}/input.txt", key_size=2048)
    print(send_requst())
    # verify("input.txt", sig, pk)
