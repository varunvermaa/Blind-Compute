"""In-memory OpenFHE binary objects for the pinned BFV configuration."""

import openfhe as fhe

from .context import create_context

CONTEXT_LIMIT = 4 * 1024
CIPHERTEXT_LIMIT = 512 * 1024
MULT_KEY_LIMIT = 1024 * 1024


def check_blob(data: bytes, limit: int) -> None:
    if not isinstance(data, bytes) or not 0 < len(data) <= limit:
        raise ValueError(f"Expected a binary payload of 1 to {limit} bytes")


def serialize(obj: fhe.CryptoContext | fhe.Ciphertext) -> bytes:
    # The native serializer also accepts private keys. Restrict it before dispatch.
    if isinstance(obj, fhe.CryptoContext):
        limit = CONTEXT_LIMIT
    elif isinstance(obj, fhe.Ciphertext):
        limit = CIPHERTEXT_LIMIT
    else:
        raise TypeError("Only contexts and ciphertexts can be serialized")
    data = fhe.Serialize(obj, fhe.BINARY)
    check_blob(data, limit)
    return data


def load_context(data: bytes) -> fhe.CryptoContext:
    check_blob(data, CONTEXT_LIMIT)
    # This release has a deterministic context encoding. Match all parameters,
    # including settings that the Python context does not expose individually.
    if data != serialize(create_context()):
        raise ValueError("Unsupported BFV context")
    context = fhe.DeserializeCryptoContextString(data, fhe.BINARY)
    if not isinstance(context, fhe.CryptoContext):
        raise ValueError("Invalid context")
    return context


def load_ciphertext(data: bytes, context: fhe.CryptoContext) -> fhe.Ciphertext:
    check_blob(data, CIPHERTEXT_LIMIT)
    ciphertext = fhe.DeserializeCiphertextString(data, fhe.BINARY)
    if (
        not isinstance(ciphertext, fhe.Ciphertext)
        or ciphertext.GetCryptoContext() is not context
        or not ciphertext.GetKeyTag()
        or ciphertext.GetEncodingType() != fhe.PlaintextEncodings.PACKED_ENCODING
        or len(ciphertext.GetElements()) != 2
    ):
        raise ValueError("Invalid or incompatible ciphertext")
    return ciphertext


def serialize_mult_key(tag: str) -> bytes:
    # An empty tag exports the entire process-wide multiplication key cache.
    if not tag:
        raise ValueError("A key tag is required")
    data = fhe.SerializeEvalMultKeyString(fhe.BINARY, tag)
    check_blob(data, MULT_KEY_LIMIT)
    return data


def load_mult_key(data: bytes, context: fhe.CryptoContext, tag: str) -> None:
    check_blob(data, MULT_KEY_LIMIT)
    fhe.DeserializeEvalMultKeyString(data, fhe.BINARY)
    keys = context.GetAllEvalMultKeys()
    if set(keys) != {tag} or len(keys[tag]) != 1 or keys[tag][0].GetKeyTag() != tag:
        raise ValueError("Expected only the operands' multiplication key")
