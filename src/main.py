from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HASH_ALGO = hashes.SHA256()


def read_file(file):
    with open(file, "rb") as f:
        data = f.read()

    return data


def sign(file, key_size):
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=key_size)

    public_key = private_key.public_key()

    digest = hashes.Hash(HASH_ALGO)
    digest.update(read_file(file))
    hash = digest.finalize()

    sig = private_key.sign(hash, padding.PSS(mgf=padding.MGF1(
        HASH_ALGO), salt_length=padding.PSS.MAX_LENGTH), HASH_ALGO)

    return public_key, sig


def verify(file, signature, public_key):
    data = read_file(file)

    digest = hashes.Hash(HASH_ALGO)
    digest.update(read_file(file))
    hash = digest.finalize()

    public_key.verify(signature, hash, padding.PSS(mgf=padding.MGF1(
        HASH_ALGO), salt_length=padding.PSS.MAX_LENGTH), HASH_ALGO)

    return


if __name__ == '__main__':
    pk, sig = sign("input.txt", 2048)
    verify("input.txt", sig, pk)
