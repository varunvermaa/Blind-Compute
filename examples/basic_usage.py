from blind_compute.crypto import add, create_context, decrypt, encrypt, generate_keys


def main() -> None:
    context = create_context()
    keys = generate_keys(context)
    first, second = 73, 7
    left = encrypt(context, keys.publicKey, first)
    right = encrypt(context, keys.publicKey, second)
    encrypted_sum = add(context, left, right)
    result = decrypt(context, keys.secretKey, encrypted_sum)
    expected = first + second

    print("Blind Compute — BFV Demonstration\n")
    print(f"Input A          {first}")
    print(f"Input B          {second}")
    print("Operation        Encrypted Addition")
    print(f"Expected Result  {expected}")
    print(f"Decrypted Result {result}")
    if result != expected:
        raise SystemExit("Verification     FAILED")
    print("Verification     PASSED")


if __name__ == "__main__":
    main()
