import pytest
from openfhe import Ciphertext, CryptoContext, KeyPair

from blind_compute.crypto import (
    MAX_INTEGER,
    MIN_INTEGER,
    PLAINTEXT_MODULUS,
    add,
    create_context,
    decrypt,
    encrypt,
    generate_keys,
)


@pytest.fixture(scope="module")
def context() -> CryptoContext:
    return create_context()


@pytest.fixture(scope="module")
def keys(context: CryptoContext) -> KeyPair:
    return generate_keys(context)


def test_context(context: CryptoContext) -> None:
    assert context.GetPlaintextModulus() == PLAINTEXT_MODULUS == 65_537
    assert context.GetMultiplicativeDepth() == 0
    assert context.GetEvalAddCount() == 1
    assert (PLAINTEXT_MODULUS - 1) % (2 * context.GetRingDimension()) == 0


def test_key_pair(keys: KeyPair) -> None:
    assert keys.good()
    assert keys.publicKey.GetKeyTag() == keys.secretKey.GetKeyTag()


@pytest.mark.parametrize("value", [MIN_INTEGER, -73, 0, 73, MAX_INTEGER])
def test_round_trip(context: CryptoContext, keys: KeyPair, value: int) -> None:
    for _ in range(3):
        ciphertext = encrypt(context, keys.publicKey, value)
        result = decrypt(context, keys.secretKey, ciphertext)
        assert type(result) is int
        assert result == value


@pytest.mark.parametrize("value", [MIN_INTEGER - 1, MAX_INTEGER + 1, 2**128])
def test_out_of_range(context: CryptoContext, keys: KeyPair, value: int) -> None:
    with pytest.raises(ValueError, match="between"):
        encrypt(context, keys.publicKey, value)


@pytest.mark.parametrize("value", ["7", 7.0, True, False, None])
def test_invalid_input(context: CryptoContext, keys: KeyPair, value: object) -> None:
    with pytest.raises(TypeError, match="Python int"):
        encrypt(context, keys.publicKey, value)


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        (73, 7, 80),
        (-73, -7, -80),
        (-73, 7, -66),
        (0, 73, 73),
        (MAX_INTEGER, 1, MIN_INTEGER),
        (MIN_INTEGER, -1, MAX_INTEGER),
        (MAX_INTEGER, MAX_INTEGER, -1),
        (MIN_INTEGER, MIN_INTEGER, 1),
    ],
)
def test_addition(
    context: CryptoContext, keys: KeyPair, first: int, second: int, expected: int
) -> None:
    left = encrypt(context, keys.publicKey, first)
    right = encrypt(context, keys.publicKey, second)
    result = add(context, left, right)
    assert isinstance(result, Ciphertext)
    assert decrypt(context, keys.secretKey, result) == expected


def test_mismatched_keys(context: CryptoContext, keys: KeyPair) -> None:
    other = generate_keys(context)
    left = encrypt(context, keys.publicKey, 1)
    right = encrypt(context, other.publicKey, 2)
    with pytest.raises(ValueError, match="same key pair"):
        add(context, left, right)
    with pytest.raises(ValueError, match="does not match"):
        decrypt(context, other.secretKey, left)


def test_reject_plaintext_operand(context: CryptoContext, keys: KeyPair) -> None:
    ciphertext = encrypt(context, keys.publicKey, 1)
    with pytest.raises(TypeError, match="two ciphertexts"):
        add(context, ciphertext, 2)


def test_key_roles(context: CryptoContext, keys: KeyPair) -> None:
    with pytest.raises(TypeError, match="public key"):
        encrypt(context, keys.secretKey, 7)
    ciphertext = encrypt(context, keys.publicKey, 7)
    with pytest.raises(TypeError, match="secret key"):
        decrypt(context, keys.publicKey, ciphertext)
