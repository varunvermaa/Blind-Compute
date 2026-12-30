import operator
from time import perf_counter_ns

from openfhe import CryptoContext, KeyPair

from .crypto import (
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
    validate_integer,
)

OPERATIONS = {
    "1": ("Addition", add, operator.add),
    "2": ("Subtraction", subtract, operator.sub),
    "3": ("Multiplication", multiply, operator.mul),
}


def _read_integer(prompt: str) -> int:
    while True:
        try:
            value = int(input(prompt).strip())
        except ValueError:
            print("Enter an integer without a decimal point.")
            continue
        try:
            validate_integer(value)
        except ValueError as error:
            print(error)
            continue
        return value


def _timing(label: str, elapsed_ns: int) -> None:
    print(f"{label:<21}{elapsed_ns / 1_000_000:.3f} ms")


def _show_result(name: str, ordinary: int, decrypted: int) -> None:
    expected = to_signed_modular(ordinary)
    print(f"\nOperation            {name}")
    if ordinary != expected:
        print(f"Ordinary result      {ordinary}")
        print(f"Expected (signed)    {expected}")
    else:
        print(f"Expected result      {expected}")
    print(f"Decrypted result     {decrypted}")
    print(f"Verification         {'PASSED' if decrypted == expected else 'FAILED'}\n")
    if ordinary != expected:
        print(f"Wraparound keeps the result in range modulo {PLAINTEXT_MODULUS}.\n")


def _calculate(
    context: CryptoContext, keys: KeyPair, choice: str, first: int, second: int
) -> None:
    name, evaluate, reference = OPERATIONS[choice]
    start = perf_counter_ns()
    left = encrypt(context, keys.publicKey, first)
    right = encrypt(context, keys.publicKey, second)
    encrypted = perf_counter_ns()
    result = evaluate(context, left, right)
    evaluated = perf_counter_ns()
    decrypted = decrypt(context, keys.secretKey, result)
    end = perf_counter_ns()

    _show_result(name, reference(first, second), decrypted)
    _timing("Encryption", encrypted - start)
    _timing("Evaluation", evaluated - encrypted)
    _timing("Decryption", end - evaluated)
    _timing("Total", end - start)


def _session() -> None:
    print("Blind Compute\nEncrypted Integer Calculator\n")
    print("Scheme               BFV-RNS")
    print(f"Supported range      {MIN_INTEGER} to {MAX_INTEGER}")
    start = perf_counter_ns()
    context = create_context()
    initialized = perf_counter_ns()
    keys = generate_keys(context)
    ready = perf_counter_ns()
    _timing("Context setup", initialized - start)
    _timing("Key generation", ready - initialized)

    while True:
        print()
        for number, (name, _, _) in OPERATIONS.items():
            print(f"[{number}] {name}")
        print("[0] Exit")
        choice = input("\nSelect operation: ").strip()
        if choice == "0":
            return
        if choice not in OPERATIONS:
            print("Invalid selection. Choose 1, 2, 3 or 0.")
            continue
        first = _read_integer("First integer: ")
        second = _read_integer("Second integer: ")
        _calculate(context, keys, choice, first, second)


def main() -> None:
    try:
        _session()
    except (EOFError, KeyboardInterrupt):
        print()


if __name__ == "__main__":
    main()
