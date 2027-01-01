# Blind Compute

Homomorphic encryption lets an evaluator compute on encrypted inputs without
seeing their values. This academic project explores how that could support
outsourced computation on sensitive data in fields such as healthcare and finance.

Phase 3 supports **addition, subtraction and multiplication** of two encrypted
signed integers. Run everything in the client (the default) or send each
calculation to a fresh Python worker on the same machine. Both modes use
OpenFHE BFV-RNS. There is no network service.

## Run the calculator

Use **Ubuntu 24.04 x86-64** with [uv](https://docs.astral.sh/uv/getting-started/installation/)
0.14.0. On Windows, use an Ubuntu 24.04 WSL2 shell. The
[pinned OpenFHE release](https://pypi.org/project/openfhe/1.6.2.0.24.4/)
requires Linux with glibc 2.39 or newer.

From the project root, install CPython 3.12.16 if needed and sync the local `.venv`.

```sh
uv python install 3.12.16
uv sync --locked

uv run --locked python -m blind_compute.cli
uv run --locked python -m blind_compute.cli --mode worker
```

Choose `1` to add, `2` to subtract or `3` to multiply. Enter two integers in
**−32,768 to 32,768 inclusive**. The menu returns after each calculation.
Use `0`, Ctrl+C or EOF to exit.

### Signed results

BFV computes modulo 65,537. The calculator rejects out-of-range inputs, but
results wrap into the signed range. For example, `32768 + 1` becomes `-32768`
and `-32768 - 1` becomes `32768`. Here is the result for `256 * 256`.

```text
Operation            Multiplication
Ordinary result      65536
Expected (signed)    -1
Decrypted result     -1
Verification         PASSED

Wraparound keeps the result in range modulo 65537.
```

The calculator independently computes the ordinary result in Python, converts
it to the signed residue and compares it with the decrypted value. The client
reports setup and key generation once per session.

## Client and worker

```mermaid
sequenceDiagram
    participant C as Trusted client
    participant W as Fresh worker
    C->>C: Generate keys once per session
    loop Each calculation
        C->>C: Validate and encrypt both inputs
        C->>W: Operation, context, two ciphertexts, optional multiplication key
        W->>W: Validate, restore and evaluate
        W->>C: Encrypted result, worker PID and evaluation time
        C->>C: Decrypt and check against signed Python arithmetic
    end
```

- [ClientSession](src/blind_compute/client.py) owns the keys and caches serialized
  context and multiplication material on first use. Local mode bypasses transport.
- The [worker](src/blind_compute/worker.py) reads one binary
  frame with explicit field lengths from stdin and writes one reply to stdout.
  Diagnostics go to stderr.
  The request contains only `add`, `subtract` or `multiply`, the BFV context,
  two ciphertexts and, for multiplication, a relinearization key. Neither the
  public nor the secret encryption key is sent.
- The [evaluator](src/blind_compute/evaluator.py) checks the request, restores
  the objects and calls the same encrypted operations as local mode. It does
  not depend on the CLI or subprocess transport.
- [Serialization](src/blind_compute/crypto/serialization.py) uses native OpenFHE
  binary APIs in memory. Export selects the current key tag because the native
  evaluation-key cache is process-wide. The worker checks lengths before loading
  objects, requires the pinned context encoding and checks ciphertext and
  evaluation-key compatibility. Recheck this encoding and the size limits when
  upgrading OpenFHE.

Each request starts a new interpreter and transfers the public material again.
The default timeout is 15 seconds. Override it with `--mode worker --timeout 30`.
The total runs from encryption through decryption, excluding input, output and
verification. Worker evaluation times only the encrypted operation. Worker
overhead is the remaining round trip, including startup, communication, object
reconstruction, response encoding and shutdown. Request and response sizes
include framing. Ciphertext sizes count just the native objects.

## Examples and checks

```sh
uv run --locked python examples/basic_usage.py
uv run --locked python examples/client_server.py
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
```

Both examples verify `73 + 7 = 80`, `73 - 7 = 66` and `20 * 5 = 100`.
The second prints client and worker PIDs and the actual transfer sizes.
OpenFHE is the only direct runtime dependency. The development group includes
pytest and Ruff. The lockfile records the tested versions. Ruff excludes the
preserved academic scripts.

## How the engine works

- `create_context()` uses BFV-RNS, the `HEStd_128_classic` security target and
  automatic ring sizing. Depth 1 allows one multiplication of fresh ciphertexts.
  OpenFHE requires leaving the explicit addition count at zero for this setting.
  Independent calculations can reuse the context. Chained products are unsupported.
- `generate_keys(context)` creates the key pair and a multiplication evaluation
  key once per session. OpenFHE uses this key to reduce a product back to the
  usual ciphertext size (relinearization). Keys stay in memory.
- `encrypt` uses the public key and one packed slot per Python `int`. It rejects
  booleans and other types. `add`, `subtract` and `multiply` take only a context
  and two ciphertexts under the same key. The local caller uses the secret key
  to decrypt the result.

## Threat model

The client is trusted and keeps the secret key in memory. The worker is assumed
to follow the protocol. It sees ciphertexts, public evaluation material, key
identifiers, the operation and message sizes. Separate processes on the same
machine do not provide complete OS isolation. Homomorphic encryption alone
does not establish result integrity or protect against malicious computation.
The local comparison detects arithmetic discrepancies for these examples.

Native serialization provides neither authentication nor a security sandbox.
Arbitrary untrusted payloads and public network deployment are out of scope.
This research prototype has no independent security audit and is unsuitable
for production data.

## Academic materials

- `project/` contains the original NumPy implementation, command-line demo and
  Flask app. They retain their original layout and separate dependencies.
  The new engine imports none of this code.
- `Reference/` contains research papers and experimental algorithms.
- `Summary/` contains the original report, poster and presentation.
