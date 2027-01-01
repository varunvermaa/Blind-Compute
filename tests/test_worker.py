import os
import subprocess
import sys
from dataclasses import fields, replace
from pathlib import Path

import openfhe as fhe
import pytest

from blind_compute import client
from blind_compute.client import ClientSession, WorkerError, run_worker
from blind_compute.crypto import (
    create_context,
    decrypt,
    encrypt,
    generate_keys,
)
from blind_compute.crypto.serialization import (
    CIPHERTEXT_LIMIT,
    load_ciphertext,
    load_context,
    serialize,
    serialize_mult_key,
)
from blind_compute.evaluator import Request
from blind_compute.worker import (
    MAX_REQUEST,
    decode_request,
    decode_response,
    encode_request,
)


@pytest.fixture(scope="module")
def session() -> ClientSession:
    return ClientSession()


@pytest.fixture(scope="module")
def operands() -> Request:
    context = create_context()
    keys = generate_keys(context)
    return Request(
        "add",
        serialize(context),
        serialize(encrypt(context, keys.publicKey, 73)),
        serialize(encrypt(context, keys.publicKey, 7)),
    )


def test_binary_round_trip(operands: Request) -> None:
    context = load_context(operands.context)
    keys = generate_keys(context)
    ciphertext = encrypt(context, keys.publicKey, -73)
    restored = load_ciphertext(serialize(ciphertext), context)
    assert decrypt(context, keys.secretKey, restored) == -73
    with pytest.raises(TypeError, match="Only contexts"):
        serialize(keys.publicKey)
    with pytest.raises(ValueError, match="tag"):
        serialize_mult_key("")


@pytest.mark.parametrize(
    ("operation", "first", "second", "expected"),
    [
        ("add", 73, 7, 80),
        ("subtract", 73, 7, 66),
        ("subtract", -32768, 1, 32768),
        ("multiply", 20, 5, 100),
        ("multiply", -10, 5, -50),
        ("multiply", 0, 73, 0),
        ("multiply", 256, 256, -1),
        ("multiply", 300, 300, 24463),
    ],
)
def test_worker_matches_local(
    session: ClientSession, operation: str, first: int, second: int, expected: int
) -> None:
    local = session.calculate(operation, first, second)
    remote = session.calculate(operation, first, second, mode="worker")
    assert local.verified and remote.verified
    assert local.decrypted == remote.decrypted == expected
    assert remote.worker is not None and remote.worker.pid != os.getpid()
    assert 0 < remote.evaluation_ns < remote.total_ns
    assert local.worker is None


def test_public_material_only(monkeypatch: pytest.MonkeyPatch) -> None:
    # Observe the real native calls and the actual bytes crossing the process boundary.
    native_serialize = fhe.Serialize
    native_export = fhe.SerializeEvalMultKeyString
    submit = client.run_worker
    objects = []
    tags = []
    requests = []
    pids = []
    response_sizes = []

    def record_object(obj: object, fmt: fhe.SERBINARY) -> bytes:
        assert type(obj) in (fhe.CryptoContext, fhe.Ciphertext)
        objects.append(type(obj))
        return native_serialize(obj, fmt)

    def record_key(fmt: fhe.SERBINARY, tag: str) -> bytes:
        assert tag
        tags.append(tag)
        return native_export(fmt, tag)

    def record_transfer(payload: bytes, timeout: float) -> bytes:
        request = decode_request(payload)
        assert encode_request(request) == payload
        requests.append(request)
        response = submit(payload, timeout)
        pid, elapsed, ciphertext = decode_response(response)
        pids.append(pid)
        response_sizes.append((len(response), len(ciphertext)))
        assert elapsed > 0
        assert isinstance(load_ciphertext(ciphertext, create_context()), fhe.Ciphertext)
        return response

    monkeypatch.setattr(fhe, "Serialize", record_object)
    monkeypatch.setattr(fhe, "SerializeEvalMultKeyString", record_key)
    monkeypatch.setattr(client, "run_worker", record_transfer)
    first, second = ClientSession(), ClientSession()
    for owner, operation in [
        (first, "add"),
        (first, "multiply"),
        (second, "multiply"),
        (first, "multiply"),
    ]:
        result = owner.calculate(operation, 8, 9, mode="worker")
        assert result.verified
        metrics = result.worker
        assert metrics is not None and metrics.pid == pids[-1]
        assert metrics.request_bytes == len(encode_request(requests[-1]))
        assert (metrics.response_bytes, metrics.result_bytes) == response_sizes[-1]
        assert metrics.left_bytes == len(requests[-1].left)
        assert metrics.right_bytes == len(requests[-1].right)

    assert {field.name for field in fields(Request)} == {
        "operation",
        "context",
        "left",
        "right",
        "mult_key",
    }
    assert objects.count(fhe.CryptoContext) == 2
    assert objects.count(fhe.Ciphertext) == 8
    assert len(tags) == len(set(tags)) == 2
    assert len(set(pids)) == 4
    assert not requests[0].mult_key
    assert requests[1].mult_key == requests[3].mult_key != requests[2].mult_key
    for request, tag in zip(requests[1:], [tags[0], tags[1], tags[0]], strict=True):
        assert load_ciphertext(request.left, create_context()).GetKeyTag() == tag


@pytest.mark.parametrize(
    "change",
    [
        {"operation": "divide"},
        {"operation": "multiply"},
        {"left": b""},
        {"right": b"x" * (CIPHERTEXT_LIMIT + 1)},
        {"context": b""},
        {"mult_key": b"unrequested"},
    ],
    ids=["operation", "missing-key", "empty", "oversized", "no-context", "extra-key"],
)
def test_invalid_request_fields(operands: Request, change: dict) -> None:
    with pytest.raises(ValueError):
        replace(operands, **change)


def test_strict_framing(operands: Request) -> None:
    data = encode_request(operands)
    for invalid in (b"", data[:10], data[:-1], data + b"extra", bytes(MAX_REQUEST + 1)):
        with pytest.raises(ValueError):
            decode_request(invalid)


@pytest.mark.parametrize("name", [b"multiply", b"invalid!"])
def test_worker_rejects_missing_key_or_invalid_operation(
    operands: Request, name: bytes
) -> None:
    # Replace only the operation in a valid keyless addition frame.
    data = name + encode_request(operands)[8:]
    process = subprocess.run(
        [sys.executable, "-m", "blind_compute.worker"],
        input=data,
        capture_output=True,
        timeout=15,
    )
    assert process.returncode == 1
    assert not process.stdout
    assert process.stderr == b"Worker could not evaluate the encrypted request.\n"


def test_worker_rejects_incompatible_context(operands: Request) -> None:
    params = fhe.CCParamsBFVRNS()
    params.SetPlaintextModulus(65537)
    params.SetMultiplicativeDepth(0)
    other = fhe.GenCryptoContext(params)
    request = replace(operands, context=serialize(other))
    with pytest.raises(WorkerError, match="exited with status 1$"):
        run_worker(encode_request(request), timeout=15)


def test_worker_rejects_truncated_ciphertext(operands: Request) -> None:
    request = replace(operands, left=operands.left[:-10])
    with pytest.raises(WorkerError, match="exited with status 1$"):
        run_worker(encode_request(request), timeout=15)


def test_worker_rejects_cross_client_material(operands: Request) -> None:
    context = create_context()
    other = generate_keys(context).publicKey
    mixed = replace(operands, right=serialize(encrypt(context, other, 1)))
    wrong_key = replace(
        operands,
        operation="multiply",
        mult_key=serialize_mult_key(other.GetKeyTag()),
    )
    for invalid in (mixed, wrong_key):
        with pytest.raises(WorkerError, match="exited with status 1$"):
            run_worker(encode_request(invalid), timeout=15)


def test_worker_lifecycle(
    session: ClientSession, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(WorkerError, match="timed out"):
        session.calculate("add", 1, 2, mode="worker", timeout=0.000001)
    assert session.calculate("add", 1, 2, mode="worker").verified
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("output", [b"", b"truncated", bytes(32)])
def test_invalid_worker_response(
    session: ClientSession, monkeypatch: pytest.MonkeyPatch, output: bytes
) -> None:
    def broken_pipe(args: list[str], **options: object) -> subprocess.CompletedProcess:
        assert args == [sys.executable, "-m", "blind_compute.worker"]
        assert options["shell"] is False
        assert options["env"] == {}
        return subprocess.CompletedProcess(args, 0, output)

    monkeypatch.setattr(subprocess, "run", broken_pipe)
    with pytest.raises(WorkerError, match="Invalid encrypted response"):
        session.calculate("add", 1, 2, mode="worker")
