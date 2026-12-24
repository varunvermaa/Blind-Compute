from openfhe import Ciphertext, CryptoContext, PrivateKey, PublicKey

from .context import MAX_INTEGER, MIN_INTEGER


def encrypt(context: CryptoContext, public_key: PublicKey, value: int) -> Ciphertext:
    if type(value) is not int:
        raise TypeError("Expected a Python int, excluding bool")
    if not MIN_INTEGER <= value <= MAX_INTEGER:
        raise ValueError(f"Expected an integer between {MIN_INTEGER} and {MAX_INTEGER}")
    if not isinstance(public_key, PublicKey):
        raise TypeError("Encryption requires a public key")
    return context.Encrypt(public_key, context.MakePackedPlaintext([value]))


def add(context: CryptoContext, left: Ciphertext, right: Ciphertext) -> Ciphertext:
    if not isinstance(left, Ciphertext) or not isinstance(right, Ciphertext):
        raise TypeError("Addition requires two ciphertexts")
    if left.GetKeyTag() != right.GetKeyTag():
        raise ValueError("Both ciphertexts must use the same key pair")
    return context.EvalAdd(left, right)


def decrypt(
    context: CryptoContext, secret_key: PrivateKey, ciphertext: Ciphertext
) -> int:
    if not isinstance(secret_key, PrivateKey) or not isinstance(ciphertext, Ciphertext):
        raise TypeError("Decryption requires a secret key and a ciphertext")
    if secret_key.GetKeyTag() != ciphertext.GetKeyTag():
        raise ValueError("Secret key does not match the ciphertext")
    plaintext = context.Decrypt(secret_key, ciphertext)
    plaintext.SetLength(1)
    return plaintext.GetPackedValue()[0]
