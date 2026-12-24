from openfhe import CryptoContext, KeyPair


def generate_keys(context: CryptoContext) -> KeyPair:
    keys = context.KeyGen()
    if not keys.good():
        raise RuntimeError("OpenFHE failed to generate a valid key pair")
    return keys
