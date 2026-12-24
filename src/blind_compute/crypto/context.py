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


def create_context() -> CryptoContext:
    parameters = CCParamsBFVRNS()
    parameters.SetSecurityLevel(SecurityLevel.HEStd_128_classic)
    parameters.SetPlaintextModulus(PLAINTEXT_MODULUS)
    parameters.SetMultiplicativeDepth(0)
    parameters.SetEvalAddCount(1)

    context = GenCryptoContext(parameters)
    context.Enable(PKESchemeFeature.PKE)
    context.Enable(PKESchemeFeature.LEVELEDSHE)
    return context
