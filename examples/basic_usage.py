import operator

from blind_compute.crypto import (
    add,
    create_context,
    decrypt,
    encrypt,
    generate_keys,
    multiply,
    subtract,
    to_signed_modular,
)


def main() -> None:
    context = create_context()
    keys = generate_keys(context)
    print("Blind Compute — BFV Demonstration\n")
    for first, symbol, second, evaluate, reference in (
        (73, "+", 7, add, operator.add),
        (73, "-", 7, subtract, operator.sub),
        (20, "*", 5, multiply, operator.mul),
    ):
        left = encrypt(context, keys.publicKey, first)
        right = encrypt(context, keys.publicKey, second)
        encrypted_result = evaluate(context, left, right)
        result = decrypt(context, keys.secretKey, encrypted_result)
        print(f"{first} {symbol} {second} = {result}", end="  ")
        if result != to_signed_modular(reference(first, second)):
            raise SystemExit("FAILED")
        print("PASSED")


if __name__ == "__main__":
    main()
