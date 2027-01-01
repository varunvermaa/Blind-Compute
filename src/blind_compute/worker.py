"""One binary request on stdin, one binary response on stdout."""

import os
import sys
from struct import Struct

from .crypto.serialization import CIPHERTEXT_LIMIT, CONTEXT_LIMIT, MULT_KEY_LIMIT
from .evaluator import Request, evaluate

# Operation and four byte lengths; response PID, evaluation nanoseconds and size.
_REQUEST = Struct("!8sIIII")
_RESPONSE = Struct("!IQI")
MAX_REQUEST = _REQUEST.size + CONTEXT_LIMIT + 2 * CIPHERTEXT_LIMIT + MULT_KEY_LIMIT


def encode_request(request: Request) -> bytes:
    parts = (request.context, request.left, request.right, request.mult_key)
    header = _REQUEST.pack(request.operation.encode("ascii"), *map(len, parts))
    return b"".join((header, *parts))


def decode_request(data: bytes) -> Request:
    if not _REQUEST.size <= len(data) <= MAX_REQUEST:
        raise ValueError("Invalid request size")
    name, context_size, left_size, right_size, key_size = _REQUEST.unpack_from(data)
    context_end = _REQUEST.size + context_size
    left_end = context_end + left_size
    right_end = left_end + right_size
    if right_end + key_size != len(data):
        raise ValueError("Invalid request lengths")
    return Request(
        name.rstrip(b"\0").decode("ascii"),
        data[_REQUEST.size : context_end],
        data[context_end:left_end],
        data[left_end:right_end],
        data[right_end:],
    )


def decode_response(data: bytes) -> tuple[int, int, bytes]:
    if not _RESPONSE.size < len(data) <= _RESPONSE.size + CIPHERTEXT_LIMIT:
        raise ValueError("Invalid response size")
    pid, elapsed, size = _RESPONSE.unpack_from(data)
    if pid in (0, os.getpid()) or not elapsed or size != len(data) - _RESPONSE.size:
        raise ValueError("Invalid response header")
    return pid, elapsed, data[_RESPONSE.size :]


def main() -> int:
    try:
        request = decode_request(sys.stdin.buffer.read(MAX_REQUEST + 1))
        result, elapsed = evaluate(request)
        header = _RESPONSE.pack(os.getpid(), elapsed, len(result))
        sys.stdout.buffer.write(header + result)
    except (ValueError, TypeError, RuntimeError, OverflowError, OSError, MemoryError):
        print("Worker could not evaluate the encrypted request.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
