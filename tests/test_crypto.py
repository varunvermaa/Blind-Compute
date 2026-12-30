from collections.abc import Callable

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
    multiply,
    subtract,
    to_signed_modular,
)

type Operation = Callable[[CryptoContext, Ciphertext, Ciphertext], Ciphertext]


@pytest.fixture(scope="module")
def context() -> CryptoContext:
    return create_context()


@pytest.fixture(scope="module")
def keys(context: CryptoContext) -> KeyPair:
    return generate_keys(context)


def test_context(context: CryptoContext) -> None:
    assert context.GetPlaintextModulus() == PLAINTEXT_MODULUS == 65_537
    assert context.GetMultiplicativeDepth() == 1
    assert context.GetEvalAddCount() == 0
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
    ("value", "expected"),
    [
        (MIN_INTEGER, MIN_INTEGER),
        (MAX_INTEGER, MAX_INTEGER),
        (MIN_INTEGER - 1, MAX_INTEGER),
        (MAX_INTEGER + 1, MIN_INTEGER),
        (PLAINTEXT_MODULUS, 0),
        (3 * PLAINTEXT_MODULUS - 4, -4),
        (-3 * PLAINTEXT_MODULUS + 4, 4),
    ],
)
def test_signed_modular(value: int, expected: int) -> None:
    assert to_signed_modular(value) == expected


@pytest.mark.parametrize(
    ("evaluate", "first", "second", "expected"),
    [
        (add, 73, 7, 80),
        (add, -73, -7, -80),
        (add, -73, 7, -66),
        (add, 0, 73, 73),
        (add, MAX_INTEGER, 1, MIN_INTEGER),
        (add, MIN_INTEGER, -1, MAX_INTEGER),
        (add, MAX_INTEGER, MAX_INTEGER, -1),
        (add, MIN_INTEGER, MIN_INTEGER, 1),
        (subtract, 73, 7, 66),
        (subtract, -73, -7, -66),
        (subtract, 73, -7, 80),
        (subtract, 7, 7, 0),
        (subtract, 0, 7, -7),
        (subtract, MIN_INTEGER, 1, MAX_INTEGER),
        (subtract, MAX_INTEGER, -1, MIN_INTEGER),
        (multiply, 20, 5, 100),
        (multiply, -20, -5, 100),
        (multiply, -10, 5, -50),
        (multiply, 0, MIN_INTEGER, 0),
        (multiply, MAX_INTEGER, 1, MAX_INTEGER),
        (multiply, MIN_INTEGER, -1, MAX_INTEGER),
        (multiply, MAX_INTEGER, MAX_INTEGER, -16_384),
        (multiply, 256, 256, -1),
        (multiply, 300, 300, 24_463),
    ],
)
def test_arithmetic(
    context: CryptoContext,
    keys: KeyPair,
    evaluate: Operation,
    first: int,
    second: int,
    expected: int,
) -> None:
    left = encrypt(context, keys.publicKey, first)
    right = encrypt(context, keys.publicKey, second)
    result = evaluate(context, left, right)
    assert isinstance(result, Ciphertext)
    assert decrypt(context, keys.secretKey, result) == expected


def test_reuse_ciphertexts(context: CryptoContext, keys: KeyPair) -> None:
    left = encrypt(context, keys.publicKey, -6)
    right = encrypt(context, keys.publicKey, 7)
    cases = [(multiply, -42), (subtract, -13), (add, 1), (multiply, -42)]
    for evaluate, expected in cases:
        result = evaluate(context, left, right)
        assert decrypt(context, keys.secretKey, result) == expected


def test_mismatched_keys(context: CryptoContext, keys: KeyPair) -> None:
    other = generate_keys(context)
    left = encrypt(context, keys.publicKey, 1)
    right = encrypt(context, other.publicKey, 2)
    for evaluate in (add, subtract, multiply):
        with pytest.raises(ValueError, match="same key pair"):
            evaluate(context, left, right)
    with pytest.raises(ValueError, match="does not match"):
        decrypt(context, other.secretKey, left)


@pytest.mark.parametrize("evaluate", [add, subtract, multiply])
def test_reject_plaintext_operand(
    context: CryptoContext, keys: KeyPair, evaluate: Operation
) -> None:
    ciphertext = encrypt(context, keys.publicKey, 1)
    with pytest.raises(TypeError, match="two ciphertexts"):
        evaluate(context, ciphertext, 2)
    with pytest.raises(TypeError, match="two ciphertexts"):
        evaluate(context, 2, ciphertext)


def test_key_roles(context: CryptoContext, keys: KeyPair) -> None:
    with pytest.raises(TypeError, match="public key"):
        encrypt(context, keys.secretKey, 7)
    ciphertext = encrypt(context, keys.publicKey, 7)
    with pytest.raises(TypeError, match="secret key"):
        decrypt(context, keys.publicKey, ciphertext)
