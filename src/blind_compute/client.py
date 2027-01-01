import math
import operator
import subprocess
import sys
from dataclasses import dataclass
from functools import cached_property
from time import perf_counter_ns

from openfhe import Ciphertext

from .crypto import create_context, decrypt, encrypt, generate_keys, to_signed_modular
from .crypto.serialization import load_ciphertext, serialize, serialize_mult_key
from .evaluator import OPERATIONS, Request
from .worker import decode_response, encode_request

DEFAULT_TIMEOUT = 15.0
_REFERENCE = {"add": operator.add, "subtract": operator.sub, "multiply": operator.mul}


@dataclass(frozen=True, slots=True)
class WorkerMetrics:
    pid: int
    serialization_ns: int
    overhead_ns: int
    deserialization_ns: int
    left_bytes: int
    right_bytes: int
    request_bytes: int
    response_bytes: int
    result_bytes: int


@dataclass(frozen=True, slots=True)
class Calculation:
    ordinary: int
    decrypted: int
    encryption_ns: int
    evaluation_ns: int
    decryption_ns: int
    total_ns: int
    worker: WorkerMetrics | None

    @property
    def verified(self) -> bool:
        return self.decrypted == to_signed_modular(self.ordinary)


class WorkerError(RuntimeError):
    """The worker failed or returned an invalid encrypted response."""


def run_worker(payload: bytes, timeout: float) -> bytes:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be finite and positive")
    try:
        process = subprocess.run(
            [sys.executable, "-m", "blind_compute.worker"],
            input=payload,
            capture_output=True,
            shell=False,
            env={},
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise WorkerError("Worker timed out") from None
    except OSError:
        raise WorkerError("Could not start worker") from None
    if process.returncode:
        raise WorkerError(f"Worker exited with status {process.returncode}")
    return process.stdout


class ClientSession:
    def __init__(self) -> None:
        start = perf_counter_ns()
        self._context = create_context()
        initialized = perf_counter_ns()
        self._keys = generate_keys(self._context)
        self.key_ns = perf_counter_ns() - initialized
        self.context_ns = initialized - start

    @cached_property
    def _context_bytes(self) -> bytes:
        return serialize(self._context)

    @cached_property
    def _mult_key_bytes(self) -> bytes:
        return serialize_mult_key(self._keys.publicKey.GetKeyTag())

    def _remote(
        self, operation: str, left: Ciphertext, right: Ciphertext, timeout: float
    ) -> tuple[Ciphertext, int, WorkerMetrics]:
        start = perf_counter_ns()
        request = Request(
            operation,
            self._context_bytes,
            serialize(left),
            serialize(right),
            self._mult_key_bytes if operation == "multiply" else b"",
        )
        payload = encode_request(request)
        sent = perf_counter_ns()
        response = run_worker(payload, timeout)
        received = perf_counter_ns()
        try:
            pid, elapsed, data = decode_response(response)
            if elapsed > received - sent:
                raise ValueError("Invalid worker timing")
            result = load_ciphertext(data, self._context)
            if result.GetKeyTag() != self._keys.publicKey.GetKeyTag():
                raise ValueError("Unexpected result key")
        except (ValueError, TypeError, RuntimeError, OverflowError, MemoryError):
            raise WorkerError("Invalid encrypted response") from None
        metrics = WorkerMetrics(
            pid=pid,
            serialization_ns=sent - start,
            overhead_ns=received - sent - elapsed,
            deserialization_ns=perf_counter_ns() - received,
            left_bytes=len(request.left),
            right_bytes=len(request.right),
            request_bytes=len(payload),
            response_bytes=len(response),
            result_bytes=len(data),
        )
        return result, elapsed, metrics

    def calculate(
        self,
        operation: str,
        first: int,
        second: int,
        *,
        mode: str = "local",
        timeout: float = DEFAULT_TIMEOUT,
    ) -> Calculation:
        if operation not in OPERATIONS or mode not in ("local", "worker"):
            raise ValueError("Unsupported operation or execution mode")
        start = perf_counter_ns()
        left = encrypt(self._context, self._keys.publicKey, first)
        right = encrypt(self._context, self._keys.publicKey, second)
        encrypted = perf_counter_ns()
        worker = None
        if mode == "worker":
            result, elapsed, worker = self._remote(operation, left, right, timeout)
        else:
            result = OPERATIONS[operation](self._context, left, right)
            elapsed = perf_counter_ns() - encrypted
        evaluated = perf_counter_ns()
        decrypted = decrypt(self._context, self._keys.secretKey, result)
        end = perf_counter_ns()
        return Calculation(
            ordinary=_REFERENCE[operation](first, second),
            decrypted=decrypted,
            encryption_ns=encrypted - start,
            evaluation_ns=elapsed,
            decryption_ns=end - evaluated,
            total_ns=end - start,
            worker=worker,
        )
