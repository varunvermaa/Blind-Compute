# Blind Compute

Homomorphic encryption lets an evaluator compute on encrypted inputs without
seeing their values. This academic project explores how that could support
outsourced computation on sensitive data in fields such as healthcare and finance.

Phase 2 supports **addition, subtraction and multiplication** of two encrypted
signed integers. The calculator runs locally in one process. Client-server
separation is planned for Phase 3. This research prototype has no independent
security audit and is unsuitable for production data.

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
it to the signed residue and compares it with the decrypted value. Setup and
key generation are timed once. Each total covers encryption of both inputs,
encrypted evaluation and decryption, excluding prompts, output and verification.

## Run the example and checks

```sh
uv run --locked python examples/basic_usage.py
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
```

The example verifies `73 + 7 = 80`, `73 - 7 = 66` and `20 * 5 = 100`.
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

See [the example](examples/basic_usage.py) and [the tests](tests/test_crypto.py)
for the public API and boundary cases.

## Academic materials

- `project/` contains the original NumPy implementation, command-line demo and
  Flask app. They retain their original layout and separate dependencies.
  The new engine imports none of this code.
- `Reference/` contains research papers and experimental algorithms.
- `Summary/` contains the original report, poster and presentation.
