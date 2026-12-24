# Blind Compute

Homomorphic encryption lets an evaluator compute on encrypted inputs without
seeing their values. This academic project explores how that could support
outsourced computation on sensitive data in fields such as healthcare and finance.

Phase 1 runs locally. It generates a key pair, encrypts two signed integers,
adds the ciphertexts and decrypts the result. The example checks that 73 + 7
returns 80. All steps run in one process. Remote evaluation, client-side key
isolation, analytics and a new web interface are future work. This research
prototype has no independent security audit and is unsuitable for production data.

## Run the example and checks

Use **Ubuntu 24.04 x86-64** with [uv](https://docs.astral.sh/uv/getting-started/installation/)
0.13.10. On Windows, run these commands inside an Ubuntu 24.04 WSL2 distribution
or Linux VM. The [pinned OpenFHE release](https://pypi.org/project/openfhe/1.6.2.0.24.4/)
ships Linux wheels requiring glibc 2.39 or newer.

From the project root, create the local `.venv` and run the checks with CPython 3.12.

```sh
uv python install 3.12.16
uv sync --locked --python 3.12.16
uv run --locked python examples/basic_usage.py
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
```

OpenFHE is the only direct runtime dependency. The development group includes
pytest and Ruff. The lockfile records the tested versions. Ruff excludes the
preserved academic scripts.

## How the engine works

- `create_context()` selects BFV-RNS with OpenFHE's `HEStd_128_classic` security
  target and automatic ring sizing. The budget is one addition and zero
  multiplication levels. Only public-key encryption and leveled evaluation
  are enabled. Addition requires no evaluation keys.
- Call `generate_keys(context)` once and reuse the context and pair.
  `encrypt` takes the public key. `add` takes the context and two ciphertexts
  under the same key. Only `decrypt` needs the secret key. Keys stay in memory.
- The prime modulus 65,537 supports packed encoding for the selected ring.
  The engine uses the first slot for one Python `int`. It rejects booleans,
  other types and inputs outside **−32,768 through 32,768**.
- Sums wrap modulo 65,537. OpenFHE decodes the centered signed result, so
  `32768 + 1` returns `-32768` and `-32768 + (-1)` returns `32768`.

See [the example](examples/basic_usage.py) and [the tests](tests/test_crypto.py)
for the public API and boundary cases.

## Academic materials

- `project/` contains the original NumPy implementation, command-line demo and
  Flask app. They retain their original layout and separate dependencies.
  The new engine imports none of this code.
- `Reference/` contains research papers and experimental algorithms.
- `Summary/` contains the original report, poster and presentation.
