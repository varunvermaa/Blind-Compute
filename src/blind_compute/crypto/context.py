from openfhe import (
    CCParamsBFVRNS,
    CryptoContext,
    GenCryptoContext,
    PKESchemeFeature,
    SecurityLevel,
)

# This prime supports packed encoding at the ring size selected by OpenFHE.
PLAINTEXT_MODULUS = 65_537
MAX_INTEGER = PLAINTEXT_MODULUS // 2
MIN_INTEGER = -MAX_INTEGER


def to_signed_modular(value: int) -> int:
    residue = value % PLAINTEXT_MODULUS
    return residue if residue <= MAX_INTEGER else residue - PLAINTEXT_MODULUS


def create_context() -> CryptoContext:
    parameters = CCParamsBFVRNS()
    parameters.SetSecurityLevel(SecurityLevel.HEStd_128_classic)
    parameters.SetPlaintextModulus(PLAINTEXT_MODULUS)
    # BFV sizes for either multiplication depth or an explicit addition count.
    parameters.SetMultiplicativeDepth(1)

    context = GenCryptoContext(parameters)
    context.Enable(PKESchemeFeature.PKE)
    context.Enable(PKESchemeFeature.KEYSWITCH)
    context.Enable(PKESchemeFeature.LEVELEDSHE)
    return context
