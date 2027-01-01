import argparse
import math

from .client import DEFAULT_TIMEOUT, ClientSession, WorkerError
from .crypto import (
    MAX_INTEGER,
    MIN_INTEGER,
    PLAINTEXT_MODULUS,
    to_signed_modular,
    validate_integer,
)

OPERATIONS = {
    "1": ("Addition", "add"),
    "2": ("Subtraction", "subtract"),
    "3": ("Multiplication", "multiply"),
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


def _calculate(session: ClientSession, mode: str, timeout: float, choice: str) -> None:
    name, operation = OPERATIONS[choice]
    first = _read_integer("First integer: ")
    second = _read_integer("Second integer: ")
    try:
        result = session.calculate(operation, first, second, mode=mode, timeout=timeout)
    except WorkerError as error:
        print(f"Calculation failed. {error}.")
        return

    _show_result(name, result.ordinary, result.decrypted)
    _timing("Encryption", result.encryption_ns)
    worker = result.worker
    if worker:
        _timing("Serialization", worker.serialization_ns)
        _timing("Worker evaluation", result.evaluation_ns)
        _timing("Worker overhead", worker.overhead_ns)
        _timing("Deserialization", worker.deserialization_ns)
    else:
        _timing("Evaluation", result.evaluation_ns)
    _timing("Decryption", result.decryption_ns)
    _timing("Total", result.total_ns)
    if worker:
        print(f"\nWorker PID           {worker.pid}")
        print(f"Input ciphertexts    {worker.left_bytes} + {worker.right_bytes} bytes")
        print(f"Request              {worker.request_bytes} bytes")
        print(f"Result ciphertext    {worker.result_bytes} bytes")
        print(f"Response             {worker.response_bytes} bytes")


def _session(mode: str, timeout: float) -> None:
    print("Blind Compute\nEncrypted Integer Calculator\n")
    print(f"Execution mode       {'Separate process' if mode == 'worker' else 'Local'}")
    print("Scheme               BFV-RNS")
    print(f"Supported range      {MIN_INTEGER} to {MAX_INTEGER}")
    session = ClientSession()
    _timing("Context setup", session.context_ns)
    _timing("Key generation", session.key_ns)

    while True:
        print()
        for number, (name, _) in OPERATIONS.items():
            print(f"[{number}] {name}")
        print("[0] Exit")
        choice = input("\nSelect operation: ").strip()
        if choice == "0":
            return
        if choice not in OPERATIONS:
            print("Invalid selection. Choose 1, 2, 3 or 0.")
            continue
        _calculate(session, mode, timeout, choice)


def main(mode: str = "local", timeout: float = DEFAULT_TIMEOUT) -> None:
    try:
        _session(mode, timeout)
    except (EOFError, KeyboardInterrupt):
        print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Encrypted integer calculator")
    parser.add_argument("--mode", choices=("local", "worker"), default="local")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="Worker timeout in seconds",
    )
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and positive")
    main(args.mode, args.timeout)
