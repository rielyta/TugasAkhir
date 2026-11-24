from phe import paillier


def keygen(n_length: int = 3072):
    return paillier.generate_paillier_keypair(n_length=n_length)


def encrypt(m: int, public_key):
    return public_key.encrypt(m)


def decrypt(c, private_key) -> int:
    return private_key.decrypt(c)


def homomorphic_add(c1, c2):
    return c1 + c2 