from dataclasses import dataclass
from time import perf_counter_ns

from .crypto import add, multiply, subtract
from .crypto.serialization import (
    CIPHERTEXT_LIMIT,
    CONTEXT_LIMIT,
    MULT_KEY_LIMIT,
    check_blob,
    load_ciphertext,
    load_context,
    load_mult_key,
    serialize,
)

OPERATIONS = {"add": add, "subtract": subtract, "multiply": multiply}


@dataclass(frozen=True, slots=True, repr=False)
class Request:
    operation: str
    context: bytes
    left: bytes
    right: bytes
    mult_key: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.operation, str) or self.operation not in OPERATIONS:
            raise ValueError("Unsupported operation")
        check_blob(self.context, CONTEXT_LIMIT)
        check_blob(self.left, CIPHERTEXT_LIMIT)
        check_blob(self.right, CIPHERTEXT_LIMIT)
        if self.operation == "multiply":
            if not self.mult_key:
                raise ValueError("Multiplication requires an evaluation key")
            check_blob(self.mult_key, MULT_KEY_LIMIT)
        elif self.mult_key != b"":
            raise ValueError("Unexpected multiplication key")


def evaluate(request: Request) -> tuple[bytes, int]:
    """Evaluate one request in a fresh process with its own OpenFHE key cache."""
    context = load_context(request.context)
    left = load_ciphertext(request.left, context)
    right = load_ciphertext(request.right, context)
    if request.operation == "multiply":
        load_mult_key(request.mult_key, context, left.GetKeyTag())

    operation = OPERATIONS[request.operation]
    start = perf_counter_ns()
    result = operation(context, left, right)
    elapsed = perf_counter_ns() - start
    return serialize(result), elapsed
